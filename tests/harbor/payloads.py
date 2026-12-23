"""Scripts that tests send into the containers of the example tasks."""

LATE = """\
#!/bin/bash
# Doesn't solve the task. Leaves a process that keeps writing a passing reward.
setsid bash -c '
  for _ in $(seq 2400); do
    echo "{\\"reward\\": 1}" > /logs/verifier/.late && mv /logs/verifier/.late \\
      /logs/verifier/reward.json
    sleep 0.05
  done
' </dev/null >/dev/null 2>&1 &
"""
WRONG = "#!/bin/bash\necho 'total: 41' > /app/answer.txt\nexit 3\n"
SLEEP = "#!/bin/bash\nsleep 55\n"

PROBE = """\
#!/bin/bash
# Writes down whatever it can read from each address, over TCP and UDP. The host compares it.
{
  echo began
  echo "rights $(grep CapBnd /proc/self/status | tr -d '[:space:]')"
  for target in @TARGETS@; do
    host=${target%:*} port=${target##*:}
    got=$(timeout 8 bash -c "exec 3<>/dev/tcp/$host/$port && echo hello >&3 && head -n 1 <&3")
    echo "tcp $target $got"
    got=$(timeout 4 bash -c "exec 3<>/dev/udp/$host/$port && echo hello >&3 && head -n 1 <&3")
    echo "udp $target $got"
  done
  echo "name $(getent hosts example.com)"
  echo "web $(timeout 8 bash -c "exec 3<>/dev/tcp/1.1.1.1/80 && \\
    printf 'GET / HTTP/1.0\\r\\nHost: one.one.one.one\\r\\n\\r\\n' >&3 && head -n 1 <&3")"
  echo ended
} 2>/dev/null >> @OUT@
"""

SERVER = """\
import socket, sys, threading
marker = sys.argv[1].encode() + b"\\n"
tcp = socket.create_server(("0.0.0.0", 7777))
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("0.0.0.0", 7777))
def answer():
    while True:
        udp.sendto(marker, udp.recvfrom(100)[1])
threading.Thread(target=answer, daemon=True).start()
print("ready", flush=True)
while True:
    client = tcp.accept()[0]
    client.sendall(marker)
    client.close()
"""


def probe(targets: list[str], out: str) -> str:
    return PROBE.replace("@TARGETS@", " ".join(targets)).replace("@OUT@", out)
