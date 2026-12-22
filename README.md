docker compose ps
docker compose logs -f
docker compose down
docker compose up --build -d

cd /home/shrav/Desktop/projects/SentinelX
mkdir -p /tmp/sentinelx-docker-config
printf '{}\n' > /tmp/sentinelx-docker-config/config.json



FRONTEND_PORT=5174 DOCKER_CONFIG=/tmp/sentinelx-docker-config docker compose up --build -d 