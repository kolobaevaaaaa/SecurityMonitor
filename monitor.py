
import threading
from datetime import datetime
from queue import Queue

from collector import collect_events
from detector import detect_attacks
from responder import process_incidents


class Monitor:

    def __init__(self, interval=1):
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread = None
        self.messages = Queue()

    def is_running(self):
        return (
            self.thread is not None
            and self.thread.is_alive()
        )

    def start(self):

        if self.is_running():
            return False

        self.stop_event.clear()

        self.thread = threading.Thread(
            target=self.run,
            daemon=True
        )

        self.thread.start()
        return True

    def stop(self):
        self.stop_event.set()

    def run(self):

        self.messages.put(
            ("status", "Мониторинг запущен")
        )

        while not self.stop_event.is_set():

            try:

                collect_events()
                detect_attacks()
                process_incidents()

                current_time = datetime.now().strftime(
                    "%H:%M:%S"
                )

                self.messages.put(
                    ("updated", current_time)
                )

            except Exception as error:

                self.messages.put(
                    ("error", str(error))
                )

                self.stop_event.set()
                break

            self.stop_event.wait(self.interval)

        self.messages.put(
            ("status", "Мониторинг остановлен")
        )


if __name__ == "__main__":

    import time

    monitor = Monitor(interval=5)

    monitor.start()

    try:

        time.sleep(20)

    finally:

        monitor.stop()

        if monitor.thread:
            monitor.thread.join()

        while not monitor.messages.empty():
            print(monitor.messages.get())

        print("Испытание мониторинга завершено.")
