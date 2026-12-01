# AccessLens

AccessLens analyzes AWS IAM policy JSON locally. The browser app and CLI share the same engine and bundled AWS action catalog. Policy analysis makes no network requests.

## Browser

Open `index.html` in a browser, then upload a JSON policy, paste one, or load the example. The permission graph lets you switch statements and inspect their principal, matching actions, resource scope, and conditions. Findings pair each flagged statement with a least-privilege recommendation.

To compare policies, analyze the baseline and load a revised policy in **Compare policies**. The comparison shows the risk score change, the added or removed names in Allow statements, and changes to statement rules. It detects changes to resources, conditions, principals, and Deny rules even when the Allow action list is identical.

## CLI and CI

Use Node.js 24. No package installation is required.

```sh
node cli.cjs policies/scoped-storage.json
node cli.cjs policies/scoped-storage.json --fail-at 50 --json
node --test
```

The CLI exits with 0 on success, 1 when the score meets or exceeds the configured threshold, and 2 for invalid input or usage. The GitHub Actions workflow runs the tests and checks JSON policies under `policies/` on pushes and pull requests. Its threshold is 50.

## How to interpret results

The score adds the highest observed weight per finding type and caps the result at 100. The checks cover blanket access, action wildcards, broad resources, inverse selectors, wildcard principals, selected IAM permissions and sensitive data reads. Wildcard expansion uses a bundled snapshot of 23,484 AWS action entries. Refresh it from the AWS Service Reference with `pwsh -File scripts/refresh-catalog.ps1` when online.

Results describe the submitted policy's statements. AWS effective access also depends on the request context, explicit deny precedence, policy attachments, permissions boundaries, and other applicable policies. The score is a review heuristic and recommendations need workload context. Some actions require `Resource: "*"`.

- [AWS IAM policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/)

## Containers and Kubernetes

The `Dockerfile` in the repository root packages the web app with nginx. `backend/` contains a Flask service with its own Dockerfile. `k8s/` holds the Kubernetes manifests. See [DEPLOYMENT.md](DEPLOYMENT.md) for the full build, push, and Kubernetes walkthrough.
