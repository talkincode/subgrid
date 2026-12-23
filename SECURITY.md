# Security reporting

Subgrid is an early-stage control plane for Subnetra overlay networks. Do **not** deploy the M0 bootstrap build on an exposed public interface.

## Key and state boundaries

- **Master key file**: Always store the envelope encryption master key outside the SQLite directory with mode `0400`. Never commit it to Git or pass it on the command line.
- **Per-link PSKs**: Each Hub–Spoke link uses a unique 256-bit random PSK. Secrets are never serialized into `status --json`, console HTML responses, or audit logs.
- **SQLite database**: Protect `subgrid.db*` with OS permissions (`0600` in a `0700` directory). Direct database writers can alter operator privileges.
- **Subnetra control socket**: Keep `/run/subnetra/subnetra.sock` at mode `0600` inside a `0700` runtime directory.

## Report privately

Check the [repository security page](https://github.com/talkincode/subgrid/security) for private vulnerability reporting. If unavailable, open a minimal issue asking for a private contact channel without disclosing vulnerability details.

Include the affected commit, component, impact, and minimal reproduction using synthetic data only.
