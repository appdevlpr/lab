#!/bin/bash
echo "Building M3UA Scanner..."

# Check dependencies
pkg-config --exists libosmo-sigtran
if [ $? -ne 0 ]; then
    echo "Error: libosmo-sigtran development files not found"
    echo "Please install libosmo-sigtran-dev package"
    exit 1
fi

# Create build directory
mkdir -p build
cd build

# Build the scanner
make -j$(nproc)

if [ $? -eq 0 ]; then
    echo "✅ Build successful!"
    echo "Scanner binary: ./m3ua-scanner"
    echo ""
    echo "Usage examples:"
    echo "  ./m3ua-scanner 10.0.1.100 2905"
    echo "  python3 python/m3ua_wrapper.py"
else
    echo "❌ Build failed"
    exit 1
fi

