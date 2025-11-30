import sqlite3

db_path = "/Users/caiminjun/Desktop/final project/instance/secure_auth.db"
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# 1️⃣ 列出資料庫裡的所有表格
cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
tables = cursor.fetchall()

print("資料庫表格:")
for table_tuple in tables:
    table_name = table_tuple[0]
    print(f"\n表格名稱: {table_name}")

    # 2️⃣ 取得欄位名稱
    cursor.execute(f"PRAGMA table_info({table_name});")
    columns_info = cursor.fetchall()
    column_names = [col[1] for col in columns_info]  # col[1] 是欄位名稱
    print("欄位名稱:", column_names)

    # 3️⃣ 讀取資料
    cursor.execute(f"SELECT * FROM {table_name};")
    rows = cursor.fetchall()
    print("資料:")
    for row in rows:
        print(row)

conn.close()
