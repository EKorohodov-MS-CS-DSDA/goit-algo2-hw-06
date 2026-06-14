import json
import time
import mmh3
import math
import os

import tracemalloc

class HyperLogLog:
    def __init__(self, p=5):
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        self.alpha = self._get_alpha()
        self.small_range_correction = 5 * self.m / 2  # Поріг для малих значень

    def _get_alpha(self):
        if self.p <= 16:
            return 0.673
        elif self.p == 32:
            return 0.697
        else:
            return 0.7213 / (1 + 1.079 / self.m)

    def add(self, item):
        x = mmh3.hash(str(item), signed=False)
        j = x & (self.m - 1)
        w = x >> self.p
        self.registers[j] = max(self.registers[j], self._rho(w))

    def _rho(self, w):
        # Якщо всі біти нульові (w == 0), повертаємо максимально можливий ранг
        if w == 0:
            return 32 - self.p + 1
            
        # (w & -w) ізолює наймолодший 1-біт, 
        # а .bit_length() повертає його позицію (1-based)
        return (w & -w).bit_length()

    def count(self):
        Z = sum(2.0 ** -r for r in self.registers)
        E = self.alpha * self.m * self.m / Z
        
        if E <= self.small_range_correction:
            V = self.registers.count(0)
            if V > 0:
                return self.m * math.log(self.m / V)
        
        return E

def load_data(file_path: str):
    if not os.path.exists(file_path):
        print(f"Log file {file_path} does not exist.")
        return

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                log_entry = json.loads(line)
                ip_address = log_entry.get("remote_addr")
                if ip_address:
                    yield ip_address
            except json.JSONDecodeError:
                continue

def exact_count(file_path: str) -> int:
    unique_ips = set()
    for ip in load_data(file_path):
        unique_ips.add(ip)
    return len(unique_ips)

def hll_count(file_path: str, p: int = 14) -> float:
    hll = HyperLogLog(p=p)
    for ip in load_data(file_path):
        hll.add(ip)
    return hll.count()

def extra_check():
    print("Додаткова перевірка на генерованому наборі з великою ")
    print("Генерація 1,000,000 унікальних IP-адрес...")
    massive_dataset = [f"192.{i}.{j}.{k}" for k in range(100) for j in range(100) for i in range(100)]
    
    # Testing set memory usage
    tracemalloc.start()
    exact_set = set()
    for ip in massive_dataset:
        exact_set.add(ip)
    set_count = len(exact_set)
    _, peak_exact = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Testing HyperLogLog memory usage
    tracemalloc.start()
    hll = HyperLogLog(p=16)
    for ip in massive_dataset:
        hll.add(ip)
    hll_count = hll.count()
    _, peak_hll = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"{'Унікальні елементи':<22}{float(set_count):>18.1f}   {float(hll_count):>12.1f}")
    print(f"{'Пікова пам\'ять (MB)':<22}{peak_exact / (1024*1024):>18.2f}   {peak_hll / (1024*1024):>12.2f}")

def main():

    log_file_path = "lms-stage-access_x8.log"
    #2
    tracemalloc.start()
    start_time_exact = time.time()
    exact_count_result = exact_count(log_file_path)
    exact_count_end_time = time.time() - start_time_exact
    _, peak_exact = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    #3
    tracemalloc.start()
    start_time_hll = time.time()
    hll_count_result = hll_count(log_file_path, p=16)
    hll_count_end_time = time.time() - start_time_hll
    _, peak_hll = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print("Результати порівняння:")
    print(f"{'':<22}{'Точний підрахунок':>18}   {'HyperLogLog':>12}")
    print(f"{'Унікальні елементи':<22}{float(exact_count_result):>18.1f}   {float(hll_count_result):>12.1f}")
    print(f"{'Час виконання (сек.)':<22}{exact_count_end_time:>18.2f}   {hll_count_end_time:>12.2f}")
    
    mb_exact = peak_exact / (1024 * 1024)
    mb_hll = peak_hll / (1024 * 1024)
    print(f"{'Пікова пам\'ять (MB)':<22}{mb_exact:>18.2f}   {mb_hll:>12.2f}")

    extra_check()

if __name__ == "__main__":
    main()