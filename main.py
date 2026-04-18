from packet_monitor.app import Application
from packet_monitor.config import load_settings


if __name__ == "__main__":
    settings = load_settings()
    app = Application(settings)
    app.run()
