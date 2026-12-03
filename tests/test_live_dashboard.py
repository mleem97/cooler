# SPDX-License-Identifier: Apache-2.0
"""Mocked live dashboard/telemetry checks; never touches a real Docker daemon."""
from collections import deque
from types import SimpleNamespace
import json
import unittest
from unittest.mock import patch

from cooler import live_ui as ui
from cooler import telemetry as tm
from cooler.runtime import Result
from cooler.cli import parser


class Screen:
    def __init__(self, h=27, w=108):
        self.h, self.w = h, w
        self.lines = []
    def getmaxyx(self): return self.h, self.w
    def erase(self): self.lines.clear()
    def addnstr(self, row, col, value, limit, attr=0):
        self.lines.append((row, value[:limit]))
    def refresh(self): pass


class LiveDashboardTests(unittest.TestCase):
    def setUp(self):
        self.managed = tm.Container("coolify-proxy", "traefik:v3", "running", "healthy",
                                    "Up (healthy)", 1.2, 4.5, "12MiB / 3GiB", managed=True)
        self.other = tm.Container("customer-app", "web:v1", "running", "unhealthy",
                                  "Up (unhealthy)", 120, 25.0)
        self.exited = tm.Container("old-service", "python:3", "exited", "unknown", "Exited (1)")
        self.data = tm.Inventory((self.managed, self.other, self.exited), wazuh="active")
        self.host = {"cpu": 22.0, "memory": 54.0, "disk": 65.0, "load":(1.0,1.1,1.2),
                     "uptime":3600,"network_interface":"eth0","rx_rate":1024,
                     "tx_rate":2048,"disk_free":123456}

    def test_inventory_safely_collects_stats_and_unknown_containers(self):
        calls = []
        listing = "\n".join(json.dumps(x) for x in [
            {"Names":"coolify-proxy","Image":"traefik:v3","State":"running","Status":"Up (healthy)"},
            {"Names":"customer-app","Image":"web","State":"running","Status":"Up (unhealthy)"},
            {"Names":"old-service","Image":"python","State":"exited","Status":"Exited (1)"}])
        stats = "\n".join(json.dumps(x) for x in [
            {"Name":"coolify-proxy","CPUPerc":"1.2%","MemPerc":"4.5%"},
            {"Name":"customer-app","CPUPerc":"125.1%","MemPerc":"12.3%"}])
        def fake(argv,**kwargs):
            calls.append(argv)
            if argv[:2] == ["docker","ps"]: return Result(0,listing)
            if argv[:2] == ["docker","stats"]: return Result(0,stats)
            return Result(0,"active\n")
        found = tm.inventory(runner=fake)
        self.assertEqual(len(found.containers),3)
        self.assertTrue(found.containers[0].managed)
        self.assertFalse(found.containers[1].managed)
        self.assertEqual(found.containers[1].health,"unhealthy")
        self.assertEqual(found.containers[1].cpu,125.1)
        self.assertEqual(tm.summary(found)["unhealthy"],1)
        self.assertEqual(found.wazuh,"active")
        self.assertTrue(all("inspect" not in argv for argv in calls))
        self.assertTrue(all("Config.Env" not in argv for argv in calls))

    def test_fail_closed_inventory_and_no_raw_secrets(self):
        found=tm.inventory(runner=lambda *_a,**_k:Result(1,"","some-private-credential"))
        self.assertIn("permission",found.error)
        self.assertNotIn("credential",repr(found))
        found=tm.inventory(runner=lambda *_a,**_k:Result(0,"NOT JSON"))
        self.assertIn("cannot be parsed",found.error)

    def test_cpu_delta_and_mem_parser(self):
        total,idle=tm._cpu("cpu 10 0 20 60 10 0 0 0 0 0\n")
        self.assertEqual((total,idle),(100,70))
        self.assertEqual(tm._memory("MemTotal: 1024 kB\nMemAvailable: 512 kB")[0],50.0)
        clock=iter((10.0,12.0))
        stat=iter(("cpu 50 0 20 100 0 0 0 0 0 0", "cpu 80 0 30 150 0 0 0 0 0 0"))
        def read(path):
            if path=="/proc/stat":return next(stat)
            if path=="/proc/meminfo":return "MemTotal: 1024 kB\nMemAvailable: 512 kB"
            if path=="/proc/net/route":return "Iface Destination Gateway Flags\neth0 00000000 00000000 0003"
            if path=="/proc/net/dev":return "eth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0"
            if path=="/proc/uptime":return "3000.0 0.0"
            raise AssertionError(path)
        with patch.object(tm.shutil,"disk_usage",return_value=SimpleNamespace(total=100,free=20)), \
             patch.object(tm.os,"getloadavg",return_value=(0.2,0.3,0.4)):
            sampler=tm.HostSampler(reader=read,clock=lambda:next(clock))
            first=sampler.sample()
            second=sampler.sample()
        self.assertIsNone(first["cpu"])
        self.assertEqual(second["cpu"],33.3)
        self.assertEqual(second["disk"],80)
        self.assertEqual(second["memory"],50)

    def test_unknown_stays_readonly_and_sort_filters(self):
        self.assertNotIn(self.other.name,ui.BY_NAME)
        self.assertIn(self.other,ui.visible(1,self.data))
        self.assertEqual(ui.visible(1,self.data,query="CUSTOMER"),[self.other])
        self.assertEqual(ui.visible(1,self.data,mode="attention"),[self.other,self.exited])
        self.assertEqual(ui.visible(1,self.data,sort="cpu")[0],self.other)
        self.assertEqual(ui.visible(1,self.data,sort="ram")[0],self.other)
        self.assertIn(self.other,ui.visible(2,self.data))
        self.assertNotIn(self.managed,ui.visible(2,self.data))
        with self.assertRaises(ValueError):ui.visible(1,self.data,mode="invalid")

    def test_docker_down_does_not_claim_missing_services(self):
        broken=tm.Inventory((),error="Docker unavailable")
        known=ui.known_rows(broken)
        self.assertTrue(known)
        self.assertTrue(all(x.state!="missing" for x in known))

    def test_sanitized_terminal_text_small_screen_and_graph(self):
        self.assertEqual(ui.clean("\x1b[31mred\nhello\u202ex"),"red hellox")
        self.assertEqual(tm.sparkline([0,50,100],width=3),"▁▄█")
        tiny=Screen(9,40)
        self.assertEqual(ui.draw(tiny,tab=0,selected=0,data=self.data,host=self.host,
                                 history={"cpu":[],"memory":[]},message=""),[])
        self.assertIn("Expand",str(tiny.lines))
        screen=Screen()
        shown=ui.draw(screen,tab=0,selected=0,data=self.data,host=self.host,
                      history={"cpu":[10,20,30],"memory":[60,50,40]},message="read-only")
        self.assertTrue(shown)
        output="\n".join(x[1] for x in screen.lines)
        for text in ("COOLER","CPU","RAM","Docker","coolify-proxy"):
            self.assertIn(text,output)

    def test_unmanaged_logs_use_fixed_argv(self):
        with patch.object(ui,"command_run",return_value=Result(0,"line 1\n")) as mock:
            self.assertIn("line 1",ui._logs(self.other))
            self.assertEqual(mock.call_args.args[0][:3],["docker","logs","--timestamps"])
        with self.assertRaises(ValueError):ui._logs(tm.Container("--unsafe","x","running","none",""))

    def test_worker_starts_lazily_and_is_bounded(self):
        with patch.object(tm,"ThreadPoolExecutor") as executor:
            worker=tm.BackgroundInventory(seconds=6)
            executor.assert_not_called()
            fake=SimpleNamespace(done=lambda:False)
            executor.return_value.submit.return_value=fake
            worker.tick(0)
            executor.assert_called_once_with(max_workers=1,thread_name_prefix="cooler-inventory")
            worker.tick(1)
            executor.return_value.submit.assert_called_once()
            worker.close()
            executor.return_value.shutdown.assert_called_once_with(wait=False,cancel_futures=True)

    def test_metrics_cli_registered(self):
        options=parser().parse_args(["metrics","--json","--no-docker"])
        self.assertTrue(options.json)
        self.assertTrue(options.no_docker)


if __name__=="__main__":
    unittest.main()
