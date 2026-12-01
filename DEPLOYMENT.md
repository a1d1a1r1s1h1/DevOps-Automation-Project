# Deploying AccessLens (MSIT 3404 project)

This guide containerizes AccessLens, pushes the images to Docker Hub, and deploys them to the Kubernetes cluster built into Docker Desktop. It follows the three parts of the MSIT 3404 project brief.

| Piece | What it is | Image |
|---|---|---|
| Frontend | The AccessLens web app (`index.html`, `style.css`, `catalog.js`, `engine.js`, `ui.js`) served by nginx | `a1d1a1r1s1h1/accesslens-frontend` |
| Backend | A Flask service that started from the DigitalOcean hello app. It shows a .jpg at `/image` and adds `/health` and `/api/policies`. | `a1d1a1r1s1h1/accesslens-backend` |

![Architecture](backend/static/accesslens.jpg)

📸 marks a screenshot for the report. The commands are for PowerShell on Windows. Use `curl.exe`, not `curl`, because in Windows PowerShell `curl` is an alias for `Invoke-WebRequest`.

## Prerequisites

- Docker Desktop, running, with Kubernetes enabled
- kubectl
- Python 3.10 or later, for running the backend without Docker
- A Docker Hub account 📸 (Part 1, step 1)

## Part 1: The applications

**Frontend.** Open `index.html` in a browser, click **Load example**, and review the score, graph, and findings 📸

**Backend.** The backend began as the DigitalOcean base application:

```python
from flask import Flask
app = Flask(__name__)

@app.route('/')
def hello():
    return 'Hello, World!'
```

`backend/app.py` extends it with `/image`, which displays `static/accesslens.jpg`. It also adds `/health` and `/api/policies`.

```powershell
cd backend
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open http://localhost:5000 to see "Hello, World!" 📸, and http://localhost:5000/image to see the image 📸. Press Ctrl+C to stop the app, then run `cd ..`.

## Part 2: Containerize, push, run

The frontend `Dockerfile` (in the repository root) and `backend/Dockerfile` match the brief.

```powershell
docker login                                                                   # 📸
docker build -t a1d1a1r1s1h1/accesslens-frontend:latest .           # 📸
docker build -t a1d1a1r1s1h1/accesslens-backend:latest ./backend    # 📸
docker push a1d1a1r1s1h1/accesslens-frontend:latest                 # 📸
docker push a1d1a1r1s1h1/accesslens-backend:latest                  # 📸

docker run -d --name frontend -p 8080:80   a1d1a1r1s1h1/accesslens-frontend:latest
docker run -d --name backend  -p 5000:5000 a1d1a1r1s1h1/accesslens-backend:latest
docker ps                                                                      # 📸 both containers running
```

Open http://localhost:8080 for AccessLens 📸 and http://localhost:5000/image for the backend 📸. Also screenshot both repositories on hub.docker.com 📸

Stop the containers before Part 3: `docker rm -f frontend backend`

## Part 3: Kubernetes on Docker Desktop

The brief names minikube. This project uses the Kubernetes cluster built into Docker Desktop instead, which takes the same `kubectl` commands. Turn it on in Docker Desktop under **Settings > Kubernetes > Enable Kubernetes**, then wait for the Kubernetes status to turn green.

```powershell
kubectl config use-context docker-desktop
kubectl get nodes                                                              # 📸 one node, Ready

# 1. Backend: a deployment named "backend" with 3 replicas
kubectl create deployment backend --image=a1d1a1r1s1h1/accesslens-backend:latest --replicas=3
kubectl get pods --show-labels                                                 # 📸

# 2. Frontend: 4 replicas, then the NodePort service from node.yaml
kubectl apply -f k8s/frontend-deployment.yaml
kubectl apply -f k8s/node.yaml

# 3. Show the pod labels (the flag is --show-labels)
kubectl get pods --show-labels                                                 # 📸

# 4. Label one frontend pod so that myapp-service selects it (selector run=testp)
kubectl label pod <name-of-a-frontend-pod> run=testp                           # 📸

# 5. Find the service name
kubectl get svc                                                                # 📸
kubectl get svc -o wide

# 6. Find the endpoint IP address
kubectl describe svc myapp-service                                             # 📸 the Endpoints line shows the labeled pod's IP

# 8. Test the connection
curl.exe http://localhost:30002                                                # 📸 returns the AccessLens HTML
```

Open http://localhost:30002 in a browser to use AccessLens running in Kubernetes 📸. With Docker Desktop's default (kubeadm) cluster, NodePort services are published on `localhost`, so no tunnel is needed.

If Docker Desktop runs Kubernetes in **kind** mode, `curl.exe http://localhost:30002` is refused, because kind does not publish NodePorts to the host. The service still works inside the cluster, which you can check with `kubectl run curl --rm -it --image=curlimages/curl --restart=Never -- curl -s http://myapp-service`. To reach it from the browser, forward the port:

```powershell
kubectl port-forward svc/myapp-service 30002:80     # then open http://localhost:30002
```

Optional: to reach the backend in the cluster, run `kubectl expose deployment backend --type=NodePort --port=5000`. Then run `kubectl get svc backend` to find its port (30000 to 32767), and open `http://localhost:<that port>/image`. In kind mode, run `kubectl port-forward svc/backend <that port>:5000` first.

## CI

`.github/workflows/iam-policy.yml` runs the AccessLens tests and gates `policies/` at risk score 50. `.github/workflows/docker.yml` tests the Flask backend, builds both images, and smoke-tests the containers on every push and pull request.

## Clean up

```powershell
kubectl delete deployment backend frontend
kubectl delete svc myapp-service backend
# Optionally turn Kubernetes off again in Docker Desktop settings
```
