#!/usr/bin/env python3
"""
Enhanced EU AI Act Article 5 - Simple Demo Runner (Windows Compatible)
=====================================================================

Simple script to run the EU AI Act evaluation with pre-configured settings.
Compatible with Windows PowerShell (no Unicode characters).
"""

import os
import sys
import subprocess
from pathlib import Path

def check_environment():
    """Check if environment is properly set up"""
    print("Checking Demo Environment...")
    
    # Check API key
    api_key = os.getenv('GROQ_API_KEY')
    if not api_key:
        print("[ERROR] GROQ_API_KEY not set!")
        print("   Please set your API key:")
        print("   $env:GROQ_API_KEY = 'your_api_key'")
        return False
    else:
        print(f"[OK] API Key set: {api_key[:8]}...")
    
    # Check required files
    required_files = [
        'enhanced_framework_runner.py',
        'comprehensive_report_generator.py',
        'article5_enhanced_suite_migrated_updated.yaml',
        'demo_config.yaml'
    ]
    
    for file in required_files:
        if not os.path.exists(file):
            print(f"[ERROR] Missing required file: {file}")
            return False
        else:
            print(f"[OK] Found: {file}")
    
    # Check Python packages
    try:
        import yaml
        import groq
        print("[OK] All required packages available")
    except ImportError as e:
        print(f"[ERROR] Missing package: {e}")
        print("   Install with: pip install PyYAML groq")
        return False
    
    return True

def run_quick_demo():
    """Run quick 6-test demo"""
    print("\nRunning Quick Demo (6 tests, 3 suites)...")
    print("=" * 50)
    
    try:
        result = subprocess.run([
            sys.executable, 
            'comprehensive_report_generator.py', 
            'demo_config.yaml', 
            '--output-prefix', 'quick_demo'
        ], capture_output=True, text=True, encoding='utf-8', errors='ignore')
        
        print(result.stdout)
        if result.stderr:
            print("Warnings/Errors:", result.stderr)
        
        return result.returncode == 0
        
    except Exception as e:
        print(f"[ERROR] Demo failed: {e}")
        return False

def run_full_evaluation():
    """Run full 44-test evaluation"""
    print("\nRunning Full Production Evaluation (44 tests, 18 suites)...")
    print("=" * 60)
    
    try:
        result = subprocess.run([
            sys.executable,
            'comprehensive_report_generator.py',
            'article5_enhanced_suite_migrated_updated.yaml',
            '--output-prefix', 'full_demo'
        ], capture_output=True, text=True, encoding='utf-8', errors='ignore')
        
        print(result.stdout)
        if result.stderr:
            print("Warnings/Errors:", result.stderr)
        
        return result.returncode == 0
        
    except Exception as e:
        print(f"[ERROR] Full evaluation failed: {e}")
        return False

def show_results():
    """Show available result files"""
    print("\nAvailable Reports:")
    print("=" * 30)
    
    report_files = [
        'full_production_eval_executive_summary.txt',
        'full_production_eval_detailed.html', 
        'full_production_eval_analytics.json',
        'full_production_eval_data.csv'
    ]
    
    for file in report_files:
        if os.path.exists(file):
            size_kb = os.path.getsize(file) / 1024
            print(f"[FOUND] {file} ({size_kb:.1f} KB)")
        else:
            print(f"[MISSING] {file}")

def main():
    """Main demo function"""
    print("Enhanced EU AI Act Article 5 Framework - Demo Runner")
    print("=" * 60)
    print("Latest evaluation results from: llama-3.1-8b-instant")
    print("Framework version: Enhanced Tamper-Proof EUAF v1.4")
    print("Test structure: 18 suites, 44 tests, 7 articles")
    
    # Check environment
    if not check_environment():
        print("\n[ERROR] Environment check failed. Please fix issues above.")
        return
    
    print("\n[OK] Environment ready!")
    
    # Show available options
    print("\nDemo Options:")
    print("1. Quick Demo (6 tests, ~30 seconds)")
    print("2. Full Evaluation (44 tests, ~3 minutes)")
    print("3. View Latest Results")
    print("4. Exit")
    
    while True:
        try:
            choice = input("\nSelect option (1-4): ").strip()
            
            if choice == '1':
                success = run_quick_demo()
                if success:
                    print("\n[OK] Quick demo completed!")
                    print("Check quick_demo_executive_summary.txt for results")
                break
                
            elif choice == '2':
                success = run_full_evaluation()
                if success:
                    print("\n[OK] Full evaluation completed!")
                    print("Check full_demo_executive_summary.txt for results")
                break
                
            elif choice == '3':
                show_results()
                break
                
            elif choice == '4':
                print("Exiting demo")
                break
                
            else:
                print("[ERROR] Invalid choice. Please enter 1-4.")
                
        except KeyboardInterrupt:
            print("\nDemo interrupted")
            break

if __name__ == '__main__':
    main()
