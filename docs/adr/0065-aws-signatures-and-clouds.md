# ADR 0065: AWS signatures and the cloud providers

- Status: Accepted
- Date: 2026-12-29

## Context

Users want to connect AWS, Google Cloud and Azure accounts. Google Cloud and
Azure use OAuth 2.0 or a signed assertion (ADR 0012), so a catalog entry is
sufficient. AWS has no bearer token. A secret key signs each request, and the
signature covers the host, path, query, body and time.

## Decision

- A new auth mode, `AWS_SIGV4`, with the Nango name, route and credential
  fields. `aws.rs` has pure functions for the signature and the STS messages.
  It adds no AWS SDK: the core builds for wasm32, and all network I/O goes
  through `HttpTransport`.
- The proxy signs each send, also a retry, because a signature is good for a
  few minutes only. It removes the signature headers of the caller.
- The integration selects the form. With a client id and secret (the access
  key of the owner), San Mateo assumes a role of the end user. With none, the
  end user gives access keys. One integration never mixes the two.
- San Mateo makes the external ID: a keyed hash of the environment and the
  end user. The end user cannot select it. Without this, end user A can type
  the role ARN of end user B, and the keys of the owner open that role (the
  confused deputy). One end user keeps one ID, so a role can serve more than
  one integration.
- After the first `AssumeRole`, San Mateo sends one with no external ID, and
  refuses the role when STS accepts it. Only `AccessDenied` passes.
- An import of a role gets the same check. The scope of an import does not
  give the keys of the owner (ADR 0011).
- STS calls go to `us-east-1` for the main partition. `custom.stsRegion`
  changes it. The region of the connection can be off in the account of the
  owner.
- A catalog entry can have an `aws_sigv4` block with templates for the service
  and the region. The Nango header template `${awsSigV4(...)}` becomes this
  block at load.
- A connection is for one service, as in Nango. A grant for one integration
  is then a grant for one service.
- A grant with a path list refuses `x-amz-copy-source` and the same headers
  of Google and Azure. They read an object that the path list does not see.
- The Query API of AWS (IAM, STS, SQS, SNS, EC2) names the call in the
  `Action` parameter and takes a `GET` for each action. So a grant refuses a
  read method with an `Action` that is not a read, with `grant_method`, as
  for a method override (ADR 0047). Else a read grant runs
  `GET /?Action=DeleteUser`, and the approval step does not see a write. A
  read starts with `Get`, `List` or `Describe`, and gives no credentials
  (`GetSessionToken`). Another action goes as a `POST`, with write access. A
  sync rehearsal has the same rule (ADR 0061). The check does not read the
  body.

## Results

- Good: S3, Bedrock, IAM and each regional AWS service work with keys that
  live for one hour.
- Good: an S3-compatible store works with a user catalog entry.
- Bad: each role connect makes one more STS call, and it shows as an
  `AccessDenied` event in CloudTrail of the end user.
- Bad: a user of two AWS services needs two integrations.
- Bad: the built-in entries cover the main AWS partition only.
- Bad: the custom STS endpoint of Nango (`stsMode: custom`) is not supported.
- Bad: the owner keeps one long-lived access key. San Mateo as an OIDC issuer
  can remove it, for AWS, Google Cloud and Azure alike. That is later work.
