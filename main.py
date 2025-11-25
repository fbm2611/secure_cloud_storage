import threading
import time


def start_server():
    from server.server import app
    app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)


def start_gui():
    from client.client_gui import main
    main()


def main():
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    
    time.sleep(2)
    
    start_gui()


if __name__ == "__main__":
    main()