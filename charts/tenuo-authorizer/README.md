# Tenuo Authorizer Helm Chart

Deploy the Tenuo authorizer as a high-availability service in Kubernetes.

## TL;DR

```bash
helm install tenuo-authorizer ./charts/tenuo-authorizer \
  --set config.trustedRoots[0]="f32e74b5b8569dc288db0109b7ec0d8eb3b4e5be7b07c647171d53fd31e7391f"
```

## Prerequisites

- Kubernetes 1.19+
- Helm 3.8.0+ for OCI installation

## Installing the Chart

```bash
# Install with default values
helm install tenuo-authorizer ./charts/tenuo-authorizer

# Install with custom values
helm install tenuo-authorizer ./charts/tenuo-authorizer -f my-values.yaml

# Install in a specific namespace
helm install tenuo-authorizer ./charts/tenuo-authorizer --namespace tenuo-system --create-namespace
```

## Installing a published OCI chart

For releases with a `chart-reference.txt` asset, install without cloning the
repository. Replace `<version>` with that release's chart version:

```bash
helm install tenuo-authorizer oci://ghcr.io/tenuo-ai/charts/tenuo-authorizer \
  --version <version> -f my-values.yaml
```

For a reproducible installation, use the complete digest reference recorded in
`chart-reference.txt` instead of the version tag:

```bash
helm install tenuo-authorizer oci://ghcr.io/tenuo-ai/charts/tenuo-authorizer@sha256:<digest> \
  -f my-values.yaml
```

The chart is built from the original Release run commit, which is recorded in
`chart-reference.txt`. Publication and retries reject tags that move away from
that source. The chart version and `appVersion` match the release and use
`tenuo/authorizer:<version>`. Earlier releases without the reference asset can
still be installed from their source checkout as shown above.

### Chart publication and retries

The Release workflow publishes the chart after the authorizer image. Publication
checks chart versions, strict lint, packaged rendering, image availability, and
an anonymous pull by digest. The immutable reference is attached to the release
and recorded in the workflow summary. Publication or verification failures fail
the Release workflow.

GHCR creates new packages as private. On first publication, make
`tenuo-ai/charts/tenuo-authorizer` public in the package settings. The anonymous
pull check fails until that visibility is configured. Then retry the
**Retry Helm chart** workflow with the published release tag. It verifies that the other jobs in the original
Release run succeeded, then reruns only its failed chart job. The original Release
run can then complete successfully and trigger downstream notifications. Other
failed publishers must be recovered before chart-only retry can proceed.
An existing chart is reused only if its packaged files match the release; the
publisher refuses to overwrite different contents under the same version.

## Uninstalling the Chart

```bash
helm uninstall tenuo-authorizer
```

## Configuration

### Basic Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicaCount` | Number of replicas | `2` |
| `image.repository` | Image repository | `tenuo/authorizer` |
| `image.tag` | Image tag | `""` (uses chart appVersion) |
| `image.pullPolicy` | Image pull policy | `IfNotPresent` |

### Tenuo Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.warrantHeader` | HTTP header for warrant | `X-Tenuo-Warrant` |
| `config.popHeader` | HTTP header for PoP signature | `X-Tenuo-PoP` |
| `config.clockToleranceSecs` | Clock tolerance for expiration | `30` |
| `config.trustedRoots` | List of trusted issuer public keys (hex) | `[]` |
| `config.debugMode` | Enable debug mode (adds deny reason header) | `false` |

### Gateway Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `gateway.tools` | Tool definitions with extraction rules | `{}` |
| `gateway.routes` | Route matching configuration | `[]` |

### Service Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `service.type` | Service type | `ClusterIP` |
| `service.port` | Service port | `9090` |
| `service.annotations` | Service annotations | `{}` |

### Health Configuration

The authorizer serves `/health`, `/healthz`, `/ready` and `/status` on a
separate health port, never on `service.port`. Behind Envoy or Istio HTTP
ext_authz the client's request path is forwarded to the authorizer and a 200
means ALLOW, so health routes on the authorization port would let any client
reach those paths on the backend without a warrant. The liveness and readiness
probes target the named `health` container port. The health port is not added
to the Service.

With a control plane and a trusted root configured, `/ready` answers 503 until
the authorizer has accepted its first signed revocation list, so a new pod
receives traffic only once it can decide requests. To change that, add
`TENUO_REVOCATION_STARTUP_GRACE` (seconds, at most 300) under `env`.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `health.port` | Health listener port (`--health-port`). `0` disables it; then also disable or replace the probes | `9091` |
| `health.legacyOnMainPort` | UNSAFE, migration only: also serve the health routes on `service.port` (`--legacy-health-on-main-port`). Logs a startup warning. Deprecated, removed in 0.4.0 | `false` |
| `livenessProbe` | Liveness probe (`GET /health` on port `health`) | see `values.yaml` |
| `readinessProbe` | Readiness probe (`GET /ready` on port `health`) | see `values.yaml` |

### Resource Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `resources.limits.cpu` | CPU limit | `200m` |
| `resources.limits.memory` | Memory limit | `128Mi` |
| `resources.requests.cpu` | CPU request | `50m` |
| `resources.requests.memory` | Memory request | `64Mi` |

### High Availability

| Parameter | Description | Default |
|-----------|-------------|---------|
| `autoscaling.enabled` | Enable HPA | `false` |
| `autoscaling.minReplicas` | Minimum replicas | `2` |
| `autoscaling.maxReplicas` | Maximum replicas | `10` |
| `autoscaling.targetCPUUtilizationPercentage` | Target CPU % | `80` |
| `podDisruptionBudget.enabled` | Enable PDB | `true` |
| `podDisruptionBudget.minAvailable` | Minimum available pods | `1` |

### Observability

The authorizer reports metrics to the Tenuo Cloud control plane via heartbeat
payloads (see `TENUO_CONTROL_PLANE_URL`). A Prometheus `/metrics` endpoint is
not currently exposed, so no ServiceMonitor is included in this chart.

## Examples

### Basic Deployment with Trusted Keys

```yaml
# values.yaml
config:
  trustedRoots:
    - "f32e74b5b8569dc288db0109b7ec0d8eb3b4e5be7b07c647171d53fd31e7391f"
    - "a1b2c3d4e5f6789..."
```

### With Gateway Configuration

```yaml
# values.yaml
config:
  trustedRoots:
    - "f32e74b5..."

gateway:
  tools:
    manage_infrastructure:
      description: "Kubernetes cluster management"
      constraints:
        cluster:
          from: path
          path: "cluster"
          required: true
        action:
          from: path
          path: "action"
          required: true
  
  routes:
    - pattern: "/api/v1/clusters/{cluster}/{action}"
      method: ["POST", "PUT"]
      tool: "manage_infrastructure"
```

### With Autoscaling

```yaml
# values.yaml
autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 20
  targetCPUUtilizationPercentage: 70

podDisruptionBudget:
  enabled: true
  minAvailable: 2
```

### Production Configuration

```yaml
# production-values.yaml
replicaCount: 3

config:
  trustedRoots:
    - "production-key-1"
    - "production-key-2"
  clockToleranceSecs: 10
  debugMode: false

resources:
  limits:
    cpu: 500m
    memory: 256Mi
  requests:
    cpu: 100m
    memory: 128Mi

autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 50
  targetCPUUtilizationPercentage: 75

podDisruptionBudget:
  enabled: true
  minAvailable: 2

affinity:
  podAntiAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        podAffinityTerm:
          labelSelector:
            matchExpressions:
              - key: app.kubernetes.io/name
                operator: In
                values:
                  - tenuo-authorizer
          topologyKey: kubernetes.io/hostname
```

## Integration with Istio

To use with Istio's external authorization:

1. Install the chart:
```bash
helm install tenuo-authorizer ./charts/tenuo-authorizer \
  --namespace tenuo-system \
  --create-namespace \
  --set config.trustedRoots[0]="YOUR_KEY_HERE"
```

2. Configure an Istio extension provider of type `envoyExtAuthzHttp` (see
   [Istio Quickstart](../../docs/quickstart/istio/)). The authorizer speaks
   Envoy's HTTP ext_authz protocol; `envoyExtAuthzGrpc` is not supported yet.
   Set `pathPrefix` (for example `/ext_authz`) on the provider and start every
   `gateway.routes[].pattern` with the same prefix. The authorizer's own
   `/health`, `/ready` and `/status` endpoints live on the separate health
   port, so they are never reachable through ext_authz; the prefix keeps the
   authorization routes unambiguous and is defense in depth.

3. Apply a `CUSTOM` AuthorizationPolicy to your services

## Upgrading

```bash
# Upgrade with new values
helm upgrade tenuo-authorizer ./charts/tenuo-authorizer -f new-values.yaml

# Upgrade to a new chart version
helm upgrade tenuo-authorizer ./charts/tenuo-authorizer --version 0.3.10
```

### Health endpoints moved to a separate port

Health and status endpoints moved from `service.port` (9090) to `health.port`
(9091). The chart's default probes already target the named `health` port. If
you override `livenessProbe` or `readinessProbe`, or scrape `/health` or
`/status` on port 9090 from outside the pod, point them at port `health`
(9091). `health.legacyOnMainPort=true` restores the old routes on 9090 for a
migration window; it is unsafe behind ext_authz without a path prefix.

## Troubleshooting

### Check pod status
```bash
kubectl get pods -l app.kubernetes.io/name=tenuo-authorizer
```

### View logs
```bash
kubectl logs -l app.kubernetes.io/name=tenuo-authorizer --tail=50
```

### Test the service
```bash
kubectl port-forward deploy/tenuo-authorizer 9091:9091
curl http://localhost:9091/health
curl http://localhost:9091/status
```

### Verify configuration
```bash
kubectl get configmap tenuo-authorizer-config -o yaml
```

## Security Considerations

- **Never enable `debugMode` in production** - it exposes denial reasons in headers
- **Use strong trusted root keys** - these are the foundation of your security
- **Trusted roots are configured via ConfigMap** - the chart uses the gateway config file as the single source of truth for trusted issuers, avoiding environment variable/config file conflicts
- **Enable PodDisruptionBudget** - ensures availability during cluster maintenance
- **Set resource limits** - prevents resource exhaustion attacks
- **Use read-only root filesystem** - reduces attack surface
- **Pod anti-affinity is enabled by default** - spreads replicas across nodes for better HA

## See Also

- [Kubernetes Integration Guide](../../docs/kubernetes.md)
- [Istio Quickstart](../../docs/quickstart/istio/)
- [Gateway Configuration Reference](../../docs/constraints#gateway-configuration-reference)
