#!/bin/bash
# setup_environment.sh

# Install dependencies on Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    git \
    autoconf \
    automake \
    libtool \
    pkg-config \
    libsctp-dev \
    libssl-dev \
    libtalloc-dev \
    libpcsclite-dev

# Clone and build libosmo-sigtran
git clone https://gitea.osmocom.org/osmocom/libosmo-sigtran.git
cd libosmo-sigtran
autoreconf -fi
./configure
make
sudo make install
sudo ldconfig

# Install Python bindings development dependencies
sudo apt-get install -y python3-dev swig

