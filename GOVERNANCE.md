# Project governance

The repository owner/maintainers control supported versions, merges,
release tags and security disclosures. Contributions require review;
privileged code, update mechanisms, trust boundaries and CI permissions
require an independent reviewer. No contributor receives default production
access. The maintainers may appoint further reviewers with repository access
configured through the host forge.

Use branch protection on `main`, disallow force pushes to protected branches,
require passing checks, signed or verified release tags, and enable private
vulnerability reporting. AI assistants act as code contributors: they do not
supply approval or represent an independent security audit.
