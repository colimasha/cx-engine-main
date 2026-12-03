import argparse
import subprocess
import os

def main():
    parser = argparse.ArgumentParser(description="CX-Engine CLI Security Tool")
    parser.add_argument("engine", choices=["ad", "web", "malware"], help="Scan engine to use")
    parser.add_argument("--target", required=True, help="Target for the scan")
    
    args = parser.parse_args()
    
    if args.engine == "ad":
        print("Running AD Scanner (Rust)...")
        # In real build, we'd use the compiled binary
        subprocess.run(["cargo", "run", "--manifest-path", "engines/ad/Cargo.toml"])
    elif args.engine == "web":
        print("Running Web Scanner (Python)...")
        subprocess.run(["python3", "engines/web/scanner.py", "--target", args.target])
    else:
        print("Engine not implemented yet.")

if __name__ == "__main__":
    main()
