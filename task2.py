import json
import math
import time
from pathlib import Path

import mmh3


class HyperLogLog:
    def __init__(self, p=14):
        if not (1 <= p <= 31):
            raise ValueError("p має бути в діапазоні від 1 до 31")

        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        self.alpha = self._get_alpha()

    def _get_alpha(self):
        if self.m == 16:
            return 0.673
        elif self.m == 32:
            return 0.697
        elif self.m == 64:
            return 0.709
        else:
            return 0.7213 / (1 + 1.079 / self.m)

    def add(self, item):
        x = mmh3.hash(str(item), signed=False)

        index = x & (self.m - 1)
        w = x >> self.p

        self.registers[index] = max(self.registers[index], self._rho(w))

    def _rho(self, w):
        width = 32 - self.p

        if w == 0:
            return width + 1

        return width - w.bit_length() + 1

    def count(self):
        z = sum(2.0 ** -register for register in self.registers)
        estimate = self.alpha * self.m * self.m / z

        # Корекція для малих значень
        if estimate <= 2.5 * self.m:
            empty_registers = self.registers.count(0)

            if empty_registers > 0:
                estimate = self.m * math.log(self.m / empty_registers)

        return estimate


def extract_ip(log_entry):
    
    possible_keys = [
        "remote_addr",
        "remote_addr ",
        "ip",
        "client_ip",
        "clientIp",
        "remoteAddress",
        "remote_address",
        "request_ip",
        "x_forwarded_for",
        "X-Forwarded-For",
    ]

    for key in possible_keys:
        value = log_entry.get(key)

        if value:            
            return str(value).split(",")[0].strip()

    return None


def iter_ips(log_file_path):
   
    total_lines = 0
    invalid_json_lines = 0
    lines_with_ip = 0
    first_object_keys = None

    with open(log_file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            total_lines += 1

            try:
                log_entry = json.loads(line)
            except json.JSONDecodeError:
                invalid_json_lines += 1
                continue

            if first_object_keys is None and isinstance(log_entry, dict):
                first_object_keys = list(log_entry.keys())

            if not isinstance(log_entry, dict):
                continue

            ip = extract_ip(log_entry)

            if ip:
                lines_with_ip += 1
                yield ip

    iter_ips.total_lines = total_lines
    iter_ips.invalid_json_lines = invalid_json_lines
    iter_ips.lines_with_ip = lines_with_ip
    iter_ips.first_object_keys = first_object_keys


def count_unique_ips_exact(log_file_path):
    unique_ips = set()

    for ip in iter_ips(log_file_path):
        unique_ips.add(ip)

    return len(unique_ips)


def count_unique_ips_hll(log_file_path, precision=14):
    hll = HyperLogLog(p=precision)

    for ip in iter_ips(log_file_path):
        hll.add(ip)

    return hll.count()


def measure_time(function, *args):
    start_time = time.time()
    result = function(*args)
    execution_time = time.time() - start_time

    return result, execution_time


if __name__ == "__main__":
    log_file_path = Path("lms-stage-access.log")

    if not log_file_path.exists():
        print(f"Файл не знайдено: {log_file_path.resolve()}")
        exit(1)

    exact_count, exact_time = measure_time(
        count_unique_ips_exact,
        log_file_path
    )

    hll_count_p3, hll_time_p3 = measure_time(
        count_unique_ips_hll,
        log_file_path,
        3
    )

    hll_count_p5, hll_time_p5 = measure_time(
        count_unique_ips_hll,
        log_file_path,
        5
    )

    hll_count_p10, hll_time_p10 = measure_time(
        count_unique_ips_hll,
        log_file_path,
        10
    )

    hll_count_p14, hll_time_p14 = measure_time(
        count_unique_ips_hll,
        log_file_path,
        14
    )

    print()
    print("Діагностика файлу:")
    print(f"Всього рядків: {getattr(iter_ips, 'total_lines', 0)}")
    print(f"Некоректних JSON-рядків: {getattr(iter_ips, 'invalid_json_lines', 0)}")
    print(f"Рядків з IP: {getattr(iter_ips, 'lines_with_ip', 0)}")

    first_keys = getattr(iter_ips, "first_object_keys", None)

    if first_keys:
        print(f"Ключі першого JSON-об'єкта: {first_keys}")

    print()
    print("Результати порівняння:")
    print(
        f"{'Метод':<25}"
        f"{'Унікальні елементи':>22}"
        f"{'Час виконання, сек.':>24}"
    )
    print("-" * 71)

    print(
        f"{'Точний підрахунок':<25}"
        f"{exact_count:>22.0f}"
        f"{exact_time:>24.6f}"
    )

    print(
        f"{'HyperLogLog p=3':<25}"
        f"{hll_count_p3:>22.0f}"
        f"{hll_time_p3:>24.6f}"
    )

    print(
        f"{'HyperLogLog p=5':<25}"
        f"{hll_count_p5:>22.0f}"
        f"{hll_time_p5:>24.6f}"
    )

    print(
        f"{'HyperLogLog p=10':<25}"
        f"{hll_count_p10:>22.0f}"
        f"{hll_time_p10:>24.6f}"
    )

    print(
        f"{'HyperLogLog p=14':<25}"
        f"{hll_count_p14:>22.0f}"
        f"{hll_time_p14:>24.6f}"
    )

    if exact_count == 0:
        print()
        print("Увага: точний підрахунок дорівнює 0.")
        print("Це означає, що IP-адреси не знайдені у відомих полях.")
        print("Подивіться на список ключів першого JSON-об'єкта вище.")
        print("Якщо поле з IP має іншу назву, додайте його в список possible_keys.")