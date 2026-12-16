#!/bin/bash
# Adapted for the agent runtime (see skills/vendor/anthropic/README.md): the
# bundling tools (parcel, @parcel/config-default, parcel-resolver-tspaths,
# html-inline) are preinstalled in the project init-artifact.sh copied, so
# nothing is installed here; the sandbox has no network.
set -e

echo "📦 Bundling React app to single HTML artifact..."

# Check if we're in a project directory
if [ ! -f "package.json" ]; then
  echo "❌ Error: No package.json found. Run this script from your project root."
  exit 1
fi

# Check if index.html exists
if [ ! -f "index.html" ]; then
  echo "❌ Error: No index.html found in project root."
  echo "   This script requires an index.html entry point."
  exit 1
fi

if [ ! -x "node_modules/.bin/parcel" ]; then
  echo "❌ Error: parcel is not in node_modules; create the project with init-artifact.sh"
  exit 1
fi

# Create Parcel config with tspaths resolver
if [ ! -f ".parcelrc" ]; then
  echo "🔧 Creating Parcel configuration with path alias support..."
  cat > .parcelrc << 'EOF'
{
  "extends": "@parcel/config-default",
  "resolvers": ["parcel-resolver-tspaths", "..."]
}
EOF
fi

# Clean previous build
echo "🧹 Cleaning previous build..."
rm -rf dist bundle.html .parcel-cache

# Build with Parcel
echo "🔨 Building with Parcel..."
# The cache goes to /tmp: the workspace is archived after the run, and
# Parcel's cache is tens of megabytes.
pnpm exec parcel build index.html --dist-dir dist --no-source-maps --cache-dir "${TMPDIR:-/tmp}/parcel-cache"

# Inline everything into single HTML
echo "🎯 Inlining all assets into single HTML file..."
pnpm exec html-inline dist/index.html > bundle.html

# Get file size
FILE_SIZE=$(du -h bundle.html | cut -f1)

echo ""
echo "✅ Bundle complete!"
echo "📄 Output: bundle.html ($FILE_SIZE)"
echo ""
echo "Copy it to /workspace/out/ and export_artifact it to deliver it."
