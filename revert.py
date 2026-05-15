import os

def replace_in_file(filepath, old_str, new_str):
    with open(filepath, 'r') as f:
        content = f.read()
    if old_str in content:
        new_content = content.replace(old_str, new_str)
        with open(filepath, 'w') as f:
            f.write(new_content)
        print(f"Reverted {filepath}")

def main():
    old_str = "github.com/CyberScoper/vantagedns_edge"
    new_str = "github.com/CyberScoper/vantagedns-server/edge"
    
    for root, dirs, files in os.walk('/root/VantageDNS/edge'):
        for file in files:
            if file.endswith('.go') or file == 'go.mod' or file.endswith('.proto'):
                filepath = os.path.join(root, file)
                replace_in_file(filepath, old_str, new_str)

if __name__ == '__main__':
    main()
