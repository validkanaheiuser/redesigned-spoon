import os
import socket
import threading

HOST = "0.0.0.0"
PORT = 9988
OUT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_requests.jsonl")
LOCK = threading.Lock()


def handle_client(conn, addr):
    buf = b""
    try:
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line:
                    with LOCK:
                        with open(OUT_PATH, "ab") as f:
                            f.write(line + b"\n")
    except Exception:
        pass
    finally:
        if buf.strip():
            with LOCK:
                with open(OUT_PATH, "ab") as f:
                    f.write(buf + b"\n")
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(16)
    print(f"Listening on {HOST}:{PORT} -> {OUT_PATH}", flush=True)
    while True:
        conn, addr = srv.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()


if __name__ == "__main__":
    main()
