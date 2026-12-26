`wstunnel/` is the library crate of https://github.com/erebe/wstunnel at v11.1.0 (`d1bc22c`) plus two unreleased fixes:

- `503aae4`: log rejected TLS certificates
- `858686c` (pull request 576): stop retrying a refused UDP tunnel in a tight loop

and one local change: `connect_error` in `ClientCreationRequest`, which tells Wisp why a connection failed.

Go back to the upstream dependency once a release has both.
