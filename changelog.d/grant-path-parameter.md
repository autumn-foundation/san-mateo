### Security

- **A path parameter cannot hide a dot segment from a grant.** A servlet
  server such as Apache Tomcat cuts the path parameters (`;name=value`)
  before it resolves the dot segments. It serves `/v3/notes/..;/admin` as
  `/v3/admin`. The path list of a grant took `..;` as the name of a segment.
  Thus an agent with the path list `/v3/notes/**` could call other paths of
  such a provider, and the policy hook, the approval request and the call
  log had a path that the provider did not serve. Now a grant call with such
  a segment gets 403 `grant_path`, with or without a path list. With a path
  list, an empty segment with path parameters (`/;a=1/`) gets it too. The
  path list is not in a release yet. ADR 0047. (#278)

### Upgrade

- A grant call with a segment such as `..;` or `.;a=1` in its path now gets
  403 `grant_path`. Send the resolved path. (#278)
