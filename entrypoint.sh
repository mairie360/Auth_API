#!/bin/bash
set -e

# Same folder as the WORKDIR of development.Dockerfile
cd /usr/src/auth

# Hot reload of the API
exec cargo watch --poll -w src -i target -x "run --bin auth_api"
