import asyncio
import socket
import uvicorn
from app.main import app


async def serve() -> None:
    bindings: list[tuple[uvicorn.Server, socket.socket]] = []
    for host in ("127.0.0.1", "192.168.118.1"):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, 8000))
            sock.listen(128)
            sock.set_inheritable(True)
            config = uvicorn.Config(app, lifespan="on", access_log=True)
            bindings.append((uvicorn.Server(config), sock))
        except OSError as error:
            print(f"SentinelX: not listening on {host}: {error}")

    await asyncio.gather(*(server.serve(sockets=[sock]) for server, sock in bindings))


if __name__ == "__main__":
    asyncio.run(serve())
