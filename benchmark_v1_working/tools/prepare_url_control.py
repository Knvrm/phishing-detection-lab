
from pathlib import Path
import pandas as pd

BASE = Path(__file__).resolve().parent.parent
RAW = BASE / "datasets" / "raw"
OUT = BASE / "datasets" / "processed"

RAW.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)

# Путь к скачанному вручную датасету
INPUT_FILE = RAW / "PhiUSIIL_Phishing_URL_Dataset.csv"

SAMPLES_PER_CLASS = 1000
RANDOM_STATE = 42

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"Не найден файл: {INPUT_FILE}\n"
        "Положи скачанный CSV в datasets/raw/"
    )

print("Чтение локального PhiUSIIL CSV...")
raw = pd.read_csv(INPUT_FILE, low_memory=False)

# Ищем столбцы независимо от регистра и пробелов
columns = {str(c).strip().lower(): c for c in raw.columns}

url_col = columns.get("url")
label_col = columns.get("label")

if url_col is None or label_col is None:
    raise ValueError(
        f"Не найдены URL и label. Столбцы файла: {list(raw.columns)}"
    )

df = pd.DataFrame({
    "url": raw[url_col],
    "uci_label": raw[label_col]
})

initial_rows = len(df)

# Очистка URL
df["url"] = df["url"].astype("string").str.strip()
df = df.dropna(subset=["url"])
df = df[df["url"].ne("")].copy()

# Очистка меток
df["uci_label"] = pd.to_numeric(df["uci_label"], errors="coerce")
df = df[df["uci_label"].isin([0, 1])].copy()

# UCI PhiUSIIL: 1 = legitimate, 0 = phishing
df["label"] = df["uci_label"].map({
    0: "phishing",
    1: "legitimate"
})

df["source"] = "UCI PhiUSIIL, dataset ID 967"
df["synthetic"] = False

after_basic = len(df)

# Удаление точных дубликатов
df = df.drop_duplicates(subset=["url"], keep="first").copy()
duplicates_removed = after_basic - len(df)

# Проверка пересечений с обучающей выборкой, если она имеется
training_path = RAW / "training_urls.csv"
overlap_removed = 0

if training_path.exists():
    train = pd.read_csv(training_path, low_memory=False)
    train_columns = {
        str(c).strip().lower(): c for c in train.columns
    }

    train_url_col = next(
        (train_columns[c] for c in ("url", "link", "uri")
         if c in train_columns),
        None
    )

    if train_url_col is None:
        raise ValueError(
            f"В training_urls.csv нет URL-столбца: {list(train.columns)}"
        )

    train_urls = set(
        train[train_url_col]
        .dropna()
        .astype(str)
        .str.strip()
    )

    overlap = df["url"].isin(train_urls)
    overlap_removed = int(overlap.sum())
    df = df[~overlap].copy()

    print("Совпадений с обучающими URL удалено:", overlap_removed)
else:
    print("training_urls.csv отсутствует.")
    print("Пересечение с обучающей выборкой не проверено.")

# Проверка количества классов
print("\nДоступно после очистки:")
print(df["label"].value_counts())

parts = []

for label in ["legitimate", "phishing"]:
    group = df[df["label"] == label]

    if len(group) < SAMPLES_PER_CLASS:
        raise ValueError(
            f"Недостаточно примеров класса {label}: {len(group)}"
        )

    parts.append(
        group.sample(
            n=SAMPLES_PER_CLASS,
            random_state=RANDOM_STATE
        )
    )

control = (
    pd.concat(parts, ignore_index=True)
    .sample(frac=1, random_state=RANDOM_STATE)
    .reset_index(drop=True)
)

control.insert(
    0,
    "sample_id",
    [f"uci_url_{i:05d}" for i in range(1, len(control) + 1)]
)

control = control[
    ["sample_id", "url", "label", "source", "synthetic"]
]

out_file = OUT / "url_control.csv"
control.to_csv(out_file, index=False, encoding="utf-8-sig")

# Отчёт аудита
report = [
    "PHIUSIIL URL CONTROL AUDIT",
    "=" * 42,
    f"Исходных строк: {initial_rows}",
    f"После базовой очистки: {after_basic}",
    f"Удалено дубликатов: {duplicates_removed}",
    f"Удалено совпадений с обучением: {overlap_removed}",
    f"Итоговый размер: {len(control)}",
    "",
    "Распределение классов:",
    control["label"].value_counts().to_string(),
    "",
    "Источник: UCI PhiUSIIL Phishing URL Dataset, ID 967.",
    "Метки: 1 = legitimate, 0 = phishing.",
    "URL не открывались и не посещались.",
    "Проверка пересечений выполнена только при наличии training_urls.csv."
]

(OUT / "url_control_audit.txt").write_text(
    "\n".join(report),
    encoding="utf-8"
)

print("\nГотово!")
print("Создан:", out_file)
print("Количество:", len(control))
print(control["label"].value_counts())
print("Отчёт:", OUT / "url_control_audit.txt")
