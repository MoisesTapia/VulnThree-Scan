#!/usr/bin/env python3

import sys
import os

# Asegura que el path raíz esté incluido
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

# Importa directamente el main de cli
from cli.main import main

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Execution interrupted by user (Ctrl+C). Exiting gracefully...")
        sys.exit(0)
