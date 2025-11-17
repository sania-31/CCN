import socket
import threading
import os
import time
import io
import datetime
import signal

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.fernet import Fernet

# optional colors
try:
    from colorama import init as color_init, Fore, Style
    color_init()
    USE_COLOR = True
except Exception:
    USE_COLOR = False
    class Dummy:
        def __getattr__(self, name): return ""
    Fore = Style = Dummy()

# optional voice libs
try:
    import sounddevice as sd
    from scipy.io.wavfile import write as wav_write
    AUDIO_OK = True
except Exception:
    AUDIO_OK = False

SERVER = "10.19.109.176"   # set server IP
PORT = 55555
DOWNLOADS = "downloads"
os.makedirs(DOWNLOADS, exist_ok=True)

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((SERVER, PORT))

nickname = None
fernet = None
current_room = "default"

def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

def listener(fernet_obj):
    global current_room
    while True:
        try:
            header = recv_exact(sock, 256).decode().strip()
            if not header.startswith("ENCRYPTED::"):
                continue
            enc_len = int(header.split("::", 1)[1])
            token = recv_exact(sock, enc_len)
            try:
                plain = fernet_obj.decrypt(token)
            except Exception:
                continue

            if plain.startswith(b"ROOMS::"):
                rooms = plain.decode().split("::", 1)[1]
                print(f"\n{Fore.CYAN}Rooms:{Style.RESET_ALL} {rooms}\n> ", end="", flush=True)
                continue

            if plain.startswith(b"ONLINE::"):
                parts = plain.decode().split("::")
                if len(parts) >= 3:
                    room = parts[1]
                    users = parts[2:]
                    print(f"\n{Fore.GREEN}Online in {room}:{Style.RESET_ALL} {', '.join(users)}\n> ", end="", flush=True)
                continue

            if plain.startswith(b"OFFLINE::"):
                parts = plain.decode().split("::")
                if len(parts) >= 3:
                    room = parts[1]
                    users = parts[2:]
                    print(f"\n{Fore.MAGENTA}Offline:{Style.RESET_ALL} {', '.join(users)}\n> ", end="", flush=True)
                continue

            if plain.startswith(b"TYPING::"):
                _, room, user, state = plain.decode().split("::")
                if user != nickname and state == "1":
                    print(f"\r{Fore.YELLOW}✏️ {user} is typing in {room}...{Style.RESET_ALL}\n> ", end="", flush=True)
                continue

            if b"||FILEDATA||" in plain:
                meta, fb = plain.split(b"||FILEDATA||", 1)
                fname = meta.decode().split("::")[1]
                save_path = os.path.join(DOWNLOADS, fname)
                with open(save_path, "wb") as wf:
                    wf.write(fb)
                print(f"\n{Fore.MAGENTA}Received file '{fname}' saved to {save_path}{Style.RESET_ALL}\n> ", end="", flush=True)
                continue

            txt = plain.decode(errors="ignore")
            if "::MSG::" in txt:
                who, _, msg = txt.partition("::MSG::")
                print(f"\n{Fore.CYAN}{who}:{Style.RESET_ALL} {msg}\n> ", end="", flush=True)
            else:
                print(f"\n{Fore.GREEN}{txt}{Style.RESET_ALL}\n> ", end="", flush=True)

        except Exception:
            break

def send_encrypted(payload_bytes):
    global fernet
    if not fernet:
        raise RuntimeError("Encryption key not established")
    token = fernet.encrypt(payload_bytes)
    header = f"ENCRYPTED::{len(token)}".ljust(256, " ").encode()
    sock.sendall(header)
    sock.sendall(token)

def ping_loop():
    while True:
        try:
            if fernet:
                send_encrypted(b"/ping")
            time.sleep(8)
        except Exception:
            break

def graceful(signum, frame):
    try:
        if fernet:
            send_encrypted(b"/leave")
    except:
        pass
    try:
        sock.close()
    except:
        pass
    print("\nExiting. Bye.")
    os._exit(0)

def recv_auth_response_and_leftover():
    buf = sock.recv(8192)
    if not buf:
        raise ConnectionError("socket closed during auth")
    idx = buf.find(b"PUBKEY::")
    if idx >= 0:
        resp_bytes = buf[:idx]
        leftover = buf[idx:]
    else:
        resp_bytes = buf
        leftover = b""
    try:
        resp_text = resp_bytes.decode(errors="ignore").strip()
    except Exception:
        resp_text = ""
    return resp_text, leftover

def main():
    global nickname, fernet, current_room
    signal.signal(signal.SIGINT, graceful)

    while True:
        print("1:Register  2:Login")
        ch = input("Enter 1 or 2: ").strip()
        if ch not in ("1", "2"):
            print("Invalid choice! Please enter 1 or 2 only.\n")
            continue

        user = input("Username: ").strip()
        pwd = input("Password: ").strip()

        if ch == "1":
            sock.sendall(f"REGISTER::{user}::{pwd}".encode())
        else:
            sock.sendall(f"LOGIN::{user}::{pwd}".encode())

        resp_text, leftover = recv_auth_response_and_leftover()
        if not resp_text:
            print("Empty response from server.")
            continue

        if not resp_text.startswith("OK::"):
            print("Server:", resp_text)
            continue

        parts = resp_text.split("::", 2)
        if len(parts) >= 2:
            print(parts[1])
        else:
            print(resp_text)

        if ch == "2":
            nickname = user
            buf = leftover
            if not buf.startswith(b"PUBKEY::"):
                tmp = sock.recv(4096)
                buf += tmp
            idx = buf.find(b"PUBKEY::")
            if idx < 0:
                header_bytes = recv_exact(sock, 64)
                header_str = header_bytes.decode(errors="ignore").strip()
                pem_len = int(header_str.split("::", 1)[1])
                server_pem = recv_exact(sock, pem_len)
            else:
                if idx > 0:
                    buf = buf[idx:]
                while len(buf) < 64:
                    buf += sock.recv(4096)
                header_bytes = buf[:64]
                rest = buf[64:]
                header_str = header_bytes.decode(errors="ignore").strip()
                pem_len = int(header_str.split("::", 1)[1])
                if len(rest) >= pem_len:
                    server_pem = rest[:pem_len]
                else:
                    server_pem = rest + recv_exact(sock, pem_len - len(rest))

            try:
                server_pub = serialization.load_pem_public_key(server_pem)
            except Exception as e:
                print("Failed to load server public key:", e)
                return

            my_key = Fernet.generate_key()
            enc_key = server_pub.encrypt(
                my_key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            sock.sendall(f"SYMKEYLEN::{len(enc_key)}".encode().ljust(128, b" "))
            sock.sendall(enc_key)
            fernet = Fernet(my_key)
            break
        else:
            print("Registration successful. Please login now.\n")
            continue

    threading.Thread(target=listener, args=(fernet,), daemon=True).start()
    threading.Thread(target=ping_loop, daemon=True).start()

    print("Commands: /rooms   /join <room>   /leave   /send <path>   /voice   /quit")
    while True:
        try:
            line = input("> ").strip()
            if not line:
                continue

            try:
                send_encrypted(b"/typing::1")
            except Exception:
                pass
            time.sleep(0.05)

            if line.startswith("/send "):
                path = line[len("/send "):].strip()
                if not os.path.exists(path):
                    print("File not found.")
                    send_encrypted(b"/typing::0")
                    continue
                with open(path, "rb") as rf:
                    fb = rf.read()
                fname = os.path.basename(path)
                payload = f"FILE::{fname}::{len(fb)}".encode() + b"||FILEDATA||" + fb
                send_encrypted(payload)
                print("File sent.")
                send_encrypted(b"/typing::0")
                continue

            if line.startswith("/rooms"):
                send_encrypted(b"/rooms")
                send_encrypted(b"/typing::0")
                continue

            if line.startswith("/join "):
                send_encrypted(line.encode())
                send_encrypted(b"/typing::0")
                continue

            if line.startswith("/voice"):
                if not AUDIO_OK:
                    print("Audio libraries not installed")
                    send_encrypted(b"/typing::0")
                    continue
                dur = 5
                fs = 44100
                print("Recording...")
                rec = sd.rec(int(dur * fs), samplerate=fs, channels=1)
                sd.wait()
                buf = io.BytesIO()
                wav_write(buf, fs, rec)
                b = buf.getvalue()
                fname = f"voice_{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}.wav"
                payload = f"FILE::{fname}::{len(b)}".encode() + b"||FILEDATA||" + b
                send_encrypted(payload)
                print("Voice sent.")
                send_encrypted(b"/typing::0")
                continue

            if line == "/leave":
                send_encrypted(b"/leave_room")
                current_room = "default"
                print(f"You left the room. Moved to '{current_room}'")
                continue

            if line == "/quit":
                send_encrypted(b"/leave")
                sock.close()
                print("You left the chat. Goodbye!")
                break

            send_encrypted(line.encode())
            send_encrypted(b"/typing::0")

        except KeyboardInterrupt:
            graceful(None, None)
            break
        except Exception as e:
            print("Send error:", e)
            try:
                sock.close()
            except:
                pass
            break

if __name__ == "__main__":
    main()