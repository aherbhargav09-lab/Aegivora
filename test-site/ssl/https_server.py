import http.server
import ssl

HOST = "127.0.0.1"
PORT = 5443

server_address = (HOST, PORT)

httpd = http.server.HTTPServer(
    server_address,
    http.server.SimpleHTTPRequestHandler
)

context = ssl.SSLContext(
    ssl.PROTOCOL_TLS_SERVER
)

context.load_cert_chain(
    certfile="ssl/server.crt",
    keyfile="ssl/server.key"
)

httpd.socket = context.wrap_socket(
    httpd.socket,
    server_side=True
)

print(
    f"HTTPS server running at "
    f"https://{HOST}:{PORT}/"
)

print("Using self-signed certificate for lab testing.")

try:
    httpd.serve_forever()

except KeyboardInterrupt:
    print("\nHTTPS server stopped.")

finally:
    httpd.server_close()
