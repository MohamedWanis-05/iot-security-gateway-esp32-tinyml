
from pathlib import Path
import csv
import duckdb

# --------------------------------------------------
# 1. Paths and configuration
# --------------------------------------------------

DATA_PATH = Path("data/raw/NF-ToN-IoT-v2.csv")
OUTPUT_DIR = Path("reports/dataset_audit")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

if not DATA_PATH.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATA_PATH.resolve()}\n"
        "Make sure you are running this script from the ML folder."
    )

# Escape single quotes in the path for the SQL query
csv_path = str(DATA_PATH.resolve()).replace("\\", "/").replace("'", "''")

# --------------------------------------------------
# 2. Connect to DuckDB and read the CSV
# --------------------------------------------------

con = duckdb.connect(database=":memory:")

print("Reading dataset metadata...")

con.execute(f"""
    CREATE VIEW dataset AS
    SELECT *
    FROM read_csv_auto(
        '{csv_path}',
        header = true,
        sample_size = 100000
    )
""")

# --------------------------------------------------
# 3. Dataset dimensions
# --------------------------------------------------

total_rows = con.execute(
    "SELECT COUNT(*) FROM dataset"
).fetchone()[0]

schema_rows = con.execute(
    "DESCRIBE SELECT * FROM dataset"
).fetchall()

columns = [row[0] for row in schema_rows]
total_columns = len(columns)

target_columns = ["Label", "Attack"]
available_targets = [
    col for col in target_columns if col in columns
]
feature_columns = [
    col for col in columns if col not in target_columns
]

print(f"\nTotal rows: {total_rows:,}")
print(f"Total columns: {total_columns}")
print(f"Input features (excluding targets): {len(feature_columns)}")
print(f"Target columns found: {available_targets}")

# --------------------------------------------------
# 4. Save schema
# --------------------------------------------------

schema_file = OUTPUT_DIR / "schema.csv"

with schema_file.open("w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow([
        "column_name",
        "column_type",
        "null",
        "key",
        "default",
        "extra"
    ])
    writer.writerows(schema_rows)

print(f"\nSaved: {schema_file}")

# --------------------------------------------------
# 5. Missing and empty values
# --------------------------------------------------

print("\nChecking missing values...")

def quote_identifier(name):
    return '"' + name.replace('"', '""') + '"'

missing_expressions = []

for col in columns:
    quoted_col = quote_identifier(col)

    missing_expressions.append(
        f"""COUNT(*) FILTER (
            WHERE {quoted_col} IS NULL
            OR TRIM(CAST({quoted_col} AS VARCHAR)) = ''
        ) AS {quoted_col}"""
    )

missing_query = (
    "SELECT " + ", ".join(missing_expressions) + " FROM dataset"
)

missing_counts = con.execute(missing_query).fetchone()

missing_file = OUTPUT_DIR / "missing_values.csv"

with missing_file.open("w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["column_name", "missing_count", "missing_percentage"])

    for col, count in zip(columns, missing_counts):
        percentage = (count / total_rows * 100) if total_rows else 0
        writer.writerow([col, count, round(percentage, 6)])

print(f"Saved: {missing_file}")

# --------------------------------------------------
# 6. Target class distributions
# --------------------------------------------------

def save_distribution(target_name):
    if target_name not in columns:
        print(f"\nTarget not found: {target_name}")
        return

    quoted_target = quote_identifier(target_name)

    query = f"""
        SELECT
            CAST({quoted_target} AS VARCHAR) AS class_name,
            COUNT(*) AS record_count
        FROM dataset
        GROUP BY 1
        ORDER BY record_count DESC
    """

    results = con.execute(query).fetchall()
    output_file = OUTPUT_DIR / f"{target_name}_distribution.csv"

    with output_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["class_name", "record_count"])
        writer.writerows(results)

    print(f"\n{target_name} classes:")
    for class_name, count in results:
        print(f"  {class_name}: {count:,}")

    print(f"Saved: {output_file}")


save_distribution("Attack")
save_distribution("Label")

# --------------------------------------------------
# 7. Save audit summary
# --------------------------------------------------

summary_file = OUTPUT_DIR / "audit_summary.txt"

with summary_file.open("w", encoding="utf-8") as f:
    f.write("NF-ToN-IoT-v2 Dataset Audit\n")
    f.write("===========================\n\n")
    f.write(f"Dataset file: {DATA_PATH}\n")
    f.write(f"Total records: {total_rows:,}\n")
    f.write(f"Total columns: {total_columns}\n")
    f.write(f"Input features (excluding targets): {len(feature_columns)}\n")
    f.write(f"Target columns found: {available_targets}\n\n")
    f.write("Column names:\n")

    for col in columns:
        f.write(f"- {col}\n")

print(f"\nSaved: {summary_file}")

con.close()

print("\nDataset audit completed successfully.")
