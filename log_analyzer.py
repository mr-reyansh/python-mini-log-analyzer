import argparse
import re
from collections import defaultdict

def analyze_log(log_file, keywords):
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: File {log_file} not found.")
        return

    total_entries = len(lines)
    print(f"Total log entries: {total_entries}")

    keyword_counts = defaultdict(int)
    ip_pattern = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
    ips = set()

    for line in lines:
        for kw in keywords:
            if kw.lower() in line.lower():
                keyword_counts[kw] += 1
        # Extract IPs
        found_ips = ip_pattern.findall(line)
        ips.update(found_ips)

    print("\nKeyword counts:")
    for kw, count in keyword_counts.items():
        print(f"  {kw}: {count}")

    print(f"\nUnique IP addresses found: {len(ips)}")
    if ips:
        print("Sample IPs:", list(ips)[:5])  # Show first 5

def main():
    parser = argparse.ArgumentParser(description='Simple Log Analyzer for Cybersecurity SOC')
    parser.add_argument('log_file', nargs='?', default='sample_log.txt', help='Path to the log file to analyze (default: sample_log.txt)')
    parser.add_argument('--keywords', nargs='*', default=['error', 'warning', 'attack', 'intrusion', 'malware'],
                        help='Keywords to search for (default: error, warning, attack, intrusion, malware)')

    args = parser.parse_args()
    analyze_log(args.log_file, args.keywords)

if __name__ == '__main__':
    main()