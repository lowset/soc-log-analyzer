from log_analyzer import analyze_log

result = analyze_log("sample.log")

print("\n========== SOC REPORT ==========\n")
print(f"INFO:      {result['info']}")
print(f"WARNING:   {result['warning']}")
print(f"ERROR:     {result['error']}")

print("\nUnique IPs:")
for ip in result["unique_ips"]:
    print(f" - {ip}")

print("\nPossible brute-force attacks:")
if result["brute_force"]:
    for ip, attempts in result["brute_force"].items():
        print(f" - {ip} ({attempts} failed attempts)")
else:
    print(" None detected")

print("\n================================\n")
