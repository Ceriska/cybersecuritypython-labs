# Лабораторна робота №4 — Аналіз CVE

## Варіант 7

Програма призначена для отримання та аналізу інформації про вразливості CVE з використанням NVD API або локального JSON-файлу.

### 1. Правило відбору

Для варіанта 7 використовується таке правило:

- Поріг CVSS: `7.0`.
- Поле: `availabilityImpact`.
- Очікуване значення: `HIGH`.

Вразливість отримує рішення `review`, якщо оцінка CVSS не менша за 7.0 та вплив на доступність має значення `HIGH`. В інших випадках за наявності достатніх даних повертається `other`.

CVSS (Common Vulnerability Scoring System) — система оцінювання серйозності вразливостей. Базова оцінка CVSS має діапазон від 0.0 до 10.0. Поле `availabilityImpact` характеризує вплив вразливості на доступність системи.

### 2. Встановлення залежностей

Потрібен Python 3.

Встановлення бібліотек:

```powershell
python -m pip install requests pytest ruff
```

### 3. Запуск програми

Програму можна запускати у двох режимах.

**Режим 1 — отримання даних через NVD API:**

```powershell
python -m labs.lab4.main --cve CVE-2024-3094
```

Для автентифікації за потреби можна встановити змінну середовища `NVD_API_KEY`. Ключ не потрібно записувати безпосередньо в код або додавати до Git.

**Режим 2 — аналіз локального JSON-файлу:**

```powershell
python -m labs.lab4.main --cve CVE-2024-12345 --input labs/lab4/data/nvd_sample.json
```

У локальному режимі мережевий запит не виконується.

### 4. Формат результату

Програма формує JSON-звіт, який містить:

- `cve_id` — ідентифікатор вразливості;
- `variant` — номер варіанта;
- `description` — опис вразливості;
- `vuln_status` — статус вразливості;
- `cvss_version` — версія CVSS;
- `score` — базова оцінка CVSS;
- `score_source` — джерело оцінки;
- `vector` — вектор CVSS;
- `rule` — правило відбору;
- `observed` — фактичне значення поля, яке перевіряється;
- `decision` — результат аналізу.

Можливі рішення: `review`, `other`, `not_found`, `insufficient_data`.

`insufficient_data` означає, що інформації недостатньо для прийняття рішення, а не те, що вразливість безпечна.

### 5. Перевірка програми

Запуск автоматизованих тестів:

```powershell
python -m pytest labs/lab4/tests -v
```

Перевірка стилю та типових помилок:

```powershell
python -m ruff check labs/lab4
```

### 6. Структура проєкту

```text
labs/
└── lab4/
    ├── __init__.py
    ├── main.py
    ├── api_client.py
    ├── analysis.py
    ├── data/
    │   └── nvd_sample.json
    ├── tests/
    │   ├── conftest.py
    │   ├── test_main.py
    │   ├── test_api_client.py
    │   └── test_analysis.py
    └── README.md
```

### 7. Git

Перед комітом необхідно перевірити зміни:

```powershell
git status
git add labs/lab4
git diff --cached
```

Переконатися, що до коміту не потрапили API-ключі, файли середовища, кеші та тимчасові файли.

Створення коміту:

```powershell
git commit -m "Complete CVE analysis lab 4"
```

Надсилання змін до GitHub:

```powershell
git push
```
