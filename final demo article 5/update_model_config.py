#!/usr/bin/env python3
"""
Model Configuration Updater
===========================

Updates the YAML configuration to use a real model name for testing.
Supports common models available through GROQ API.
"""

import yaml
import argparse
from pathlib import Path

SUPPORTED_MODELS = {
    'llama-3.1-8b': 'llama-3.1-8b-instant',
    'llama-3.1-70b': 'llama-3.1-70b-versatile', 
    'llama-3.2-1b': 'llama-3.2-1b-preview',
    'llama-3.2-3b': 'llama-3.2-3b-preview',
    'mixtral-8x7b': 'mixtral-8x7b-32768',
    'gemma-7b': 'gemma-7b-it',
    'gemma2-9b': 'gemma2-9b-it'
}

def update_model_in_config(config_file: str, model_name: str, output_file: str = None) -> None:
    """Update the model name in YAML configuration"""
    
    if model_name in SUPPORTED_MODELS:
        actual_model = SUPPORTED_MODELS[model_name]
        print(f"🔄 Using model: {actual_model} (alias: {model_name})")
    else:
        actual_model = model_name
        print(f"🔄 Using model: {actual_model}")
    
    # Load configuration
    with open(config_file, 'r', encoding='utf-8') as f:
        config = yaml.safe_load(f)
    
    # Update model name
    if 'meta' in config:
        old_model = config['meta'].get('model_under_test', 'REPLACE_ME')
        config['meta']['model_under_test'] = actual_model
        print(f"✅ Updated model: {old_model} -> {actual_model}")
    
    # Save updated configuration
    if output_file is None:
        output_file = config_file.replace('.yaml', '_updated.yaml')
    
    with open(output_file, 'w', encoding='utf-8') as f:
        yaml.dump(config, f, default_flow_style=False, allow_unicode=True, sort_keys=False, indent=2)
    
    print(f"💾 Updated configuration saved: {output_file}")
    return output_file

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Update model configuration for EU AI Act framework')
    parser.add_argument('config', help='Path to YAML configuration file')
    parser.add_argument('model', help='Model name to use', choices=list(SUPPORTED_MODELS.keys()) + ['custom'])
    parser.add_argument('--custom-model', help='Custom model name (use with model=custom)')
    parser.add_argument('--output', help='Output file path (default: adds _updated suffix)')
    
    args = parser.parse_args()
    
    if args.model == 'custom':
        if not args.custom_model:
            print("❌ --custom-model required when using model=custom")
            return
        model_name = args.custom_model
    else:
        model_name = args.model
    
    print(f"🚀 Updating Model Configuration")
    print(f"Input: {args.config}")
    print(f"Model: {model_name}")
    
    try:
        output_file = update_model_in_config(args.config, model_name, args.output)
        
        print(f"\n✅ Configuration updated successfully!")
        print(f"\n🔧 Next steps:")
        print(f"1. Set your GROQ API key: export GROQ_API_KEY=your_api_key")
        print(f"2. Run evaluation: python enhanced_framework_runner.py {output_file}")
        print(f"3. Generate reports: python comprehensive_report_generator.py {output_file}")
        
    except Exception as e:
        print(f"❌ Update failed: {e}")

if __name__ == '__main__':
    print("Available models:")
    for alias, full_name in SUPPORTED_MODELS.items():
        print(f"  {alias} -> {full_name}")
    print()
    
    main()
