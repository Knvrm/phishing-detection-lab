from pathlib import Path
import pandas as pd

# Пути к файлам
BASE_DIR = Path(__file__).resolve().parent
INPUT = BASE_DIR / "datasets/raw/scam_shield/test.csv"
OUTPUT_DIR = BASE_DIR / "datasets/processed"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# 1. Читаем исходный CSV
if not INPUT.exists():
    raise FileNotFoundError(f"Файл не найден: {INPUT}")

df = pd.read_csv(INPUT)

print("Исходный размер:", df.shape)
print("Столбцы:", list(df.columns))

# 2. Проверяем обязательные поля
required = {"text", "label"}
if not required.issubset(df.columns):
    raise ValueError(
        f"Не найдены обязательные столбцы {required}. "
        f"Обнаружены: {list(df.columns)}"
    )

# 3. Очищаем текст и метки
df["text"] = df["text"].fillna("").astype(str).str.strip()
df["label_original"] = df["label"].astype(str).str.strip().str.lower()

df = df[df["text"] != ""].copy()

# 4. Удаляем точные дубликаты сообщений
before = len(df)
df = df.drop_duplicates(subset=["text"], keep="first")
duplicates_removed = before - len(df)

# 5. Нормализуем классы
label_map = {
    "safe": "legitimate",
    "scam": "phishing",
    "spam": "spam"
}

df["label_normalized"] = df["label_original"].map(label_map)

unknown = df[df["label_normalized"].isna()]
if len(unknown):
    print("Неизвестные метки:", unknown["label_original"].unique())

# 6. Основной контрольный набор: scam + safe
control = df[
    df["label_normalized"].isin(["phishing", "legitimate"])
].copy()

control.insert(
    0,
    "sample_id",
    [f"scamshield_{i:05d}" for i in range(1, len(control) + 1)]
)

control.to_csv(
    OUTPUT_DIR / "text_control.csv",
    index=False,
    encoding="utf-8-sig"
)

# 7. Отдельно сохраняем spam
spam = df[df["label_normalized"] == "spam"].copy()

spam.to_csv(
    OUTPUT_DIR / "text_spam_aux.csv",
    index=False,
    encoding="utf-8-sig"
)

# 8. Формируем отчёт
report = [
    "SCAM-SHIELD DATASET AUDIT",
    "=" * 40,
    f"Исходных записей: {before}",
    f"Удалено дубликатов: {duplicates_removed}",
    f"Основной контрольный набор: {len(control)}",
    f"Дополнительный spam-набор: {len(spam)}",
    "",
    "Распределение исходных меток:",
    df["label_original"].value_counts().to_string(),
    "",
    "Распределение основного набора:",
    control["label_normalized"].value_counts().to_string(),
]

for col in ["origin", "channel", "source", "family"]:
    if col in df.columns:
        report.extend([
            "",
            f"Распределение по {col}:",
            df[col].value_counts(dropna=False).to_string()
        ])

(OUTPUT_DIR / "scam_shield_audit.txt").write_text(
    "\n".join(report),
    encoding="utf-8"
)

print("\nОбработка завершена!")
print("Основной набор:", len(control))
print("Дополнительный spam:", len(spam))
print("Результаты сохранены в:", OUTPUT_DIR)
print(control["label_normalized"].value_counts())
