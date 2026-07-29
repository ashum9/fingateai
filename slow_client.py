import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("127.0.0.1", 8080))
time.sleep(2) # Sleep while reload happens
s.sendall(b"slow_req\n")
print(s.recv(1024).decode().strip())
s.close()
