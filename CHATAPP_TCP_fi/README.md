***TCP Chat Application***

A Python-based TCP chat application with encrypted messaging, file transfer, voice messages, and multiple chat rooms. Supports user registration and login.

**Features:**

1) User registration & login.

2) Encrypted chat (using RSA + Fernet).

3) Multiple chat rooms.

4) File sharing.

5) Voice messages.

6) Online/offline user list.

7) Typing indicator.

8) Heartbeat-based disconnect detection.

**Requirements:**

1) Python 3.9+.

2) cryptography.

For voice messages:

1) sounddevice.

2) scipy.

For colored terminal output:

1) colorama.

**Install dependencies:**

pip install cryptography sounddevice scipy colorama.

**Setup:**

1) Download this project.

2) Update server IP in client.py:

SERVER = "YOUR_SERVER_IP"
PORT = 55555

**Directories (auto-created on first run):**

1) downloads → Client file downloads.

2) server_uploads → Server-side file storage.

----Running the Server----
python server.py

1) Listens on the specified host/port.

2) Stores registered users in users.json.

3) Maintains chat rooms and broadcasts messages.

----Running the Client----
python client.py

1) Register or login with username & password.

2) After login, use the following commands:

/rooms               → List all chat rooms
/join <room>         → Join or create a chat room
/send <path>         → Send a file
/voice               → Send a voice message 
/leave               → leaves the joined roomand moves to default room
/quit                → Quit chat


3) Chat messages are encrypted with a Fernet symmetric key.

4) Supports typing indicator and online/offline status.

----Managing Chat Rooms----

1) Default room: default is always present.

2) we can add or join rooms and can leave room. 

3) if a room is empty it will move clients in that room to default.

***Notes***

1) Pressing Enter without selecting 1 or 2 in the registration/login prompt will ask again.

2) Voice recording requires sounddevice and scipy.

3) Terminal colors require colorama.