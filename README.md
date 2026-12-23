docker compose ps
docker compose logs -f
docker compose down
docker compose up --build -d

cd /home/shrav/Desktop/projects/SentinelX
mkdir -p /tmp/sentinelx-docker-config
printf '{}\n' > /tmp/sentinelx-docker-config/config.json



FRONTEND_PORT=5174 DOCKER_CONFIG=/tmp/sentinelx-docker-config docker compose up --build -d 

http://localhost:5174/dashboard

cd ~/sentinelx-agent
source .venv/bin/activate
python -u agent.py 2>&1 | tee agent-debug.log





http://localhost:5174/dashboard

cd ~/sentinelx-agent
source .venv/bin/activate
python -u agent.py


docker compose -f observability/docker-compose.yml --env-file observability/.env up -d
docker compose up -d --build 

Test-NetConnection 127.0.0.1 -Port 8000
Test-NetConnection 127.0.0.1 -Port 5174
Test-NetConnection 127.0.0.1 -Port 3000