#!/bin/bash

# Exit on error
set -e

# Use the same version as the Python package.
VERSION=$(python -c 'from core import __version__; print(__version__)')

# Build the Docker image
echo "🚀 Building Docker image..."
docker build -t vulnthree-scan:${VERSION} -t ghcr.io/moisestapia/vulnthree-scan:${VERSION} .

# If you want to push to GitHub Container Registry, uncomment the following lines:
# echo "🔑 Logging in to GitHub Container Registry..."
# echo $GITHUB_TOKEN | docker login ghcr.io -u USERNAME --password-stdin

# echo "🚀 Pushing Docker image to GitHub Container Registry..."
# docker push ghcr.io/moisestapia/vulnthree-scan:${VERSION}

echo "✅ Done! Image tagged as:"
echo "  - vulnthree-scan:${VERSION}"
echo "  - ghcr.io/moisestapia/vulnthree-scan:${VERSION}"
