# create_sample.py

import csv
import random
from pathlib import Path

# Пути к файлам
BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "ml" / "data" / "url_dataset.csv"
OUTPUT_FILE = BASE_DIR / "datasets" / "legacy" / "lab" / "url_sample_1000.csv"

SAMPLE_SIZE = 1000

print("Загрузка датасета...")

# Читаем CSV
with open(INPUT_FILE, "r", encoding="utf-8") as f:
    reader = csv.reader(f)

    rows = list(reader)

# Header
header = rows[0]

# Данные без header
data = rows[1:]

print(f"Всего строк: {len(data)}")

# Случайная выборка
sample = random.sample(data, SAMPLE_SIZE)

print(f"Создание выборки из {SAMPLE_SIZE} ссылок...")

# Сохраняем новый CSV
with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)

    writer.writerow(header)
    writer.writerows(sample)

print(f"Готово: {OUTPUT_FILE}")