#!/bin/bash
# Adapted for the agent runtime (see skills/vendor/anthropic/README.md): the
# sandbox has no network, so instead of running create-vite and pnpm installs,
# this copies the project the docs image prebuilt at /opt/web-artifact-template
# (same stack and configuration as upstream's script produced) and links its
# installed node_modules. Nothing is downloaded or installed.

# Exit on error
set -e

TEMPLATE_DIR="/opt/web-artifact-template"

# Check if project name is provided
if [ -z "$1" ]; then
  echo "❌ Usage: bash init-artifact.sh <project-name>"
  exit 1
fi

PROJECT_NAME="$1"
# The name becomes a directory and the page title: one path segment of
# letters, digits, dot, underscore and hyphen, so it can neither leave the
# current directory nor break the substitution below.
if ! [[ "$PROJECT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "❌ Error: project name must be letters, digits, '.', '_' or '-' (got: $PROJECT_NAME)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPONENTS_TARBALL="$SCRIPT_DIR/shadcn-components.tar.gz"

# Check if components tarball exists
if [ ! -f "$COMPONENTS_TARBALL" ]; then
  echo "❌ Error: shadcn-components.tar.gz not found in script directory"
  echo "   Expected location: $COMPONENTS_TARBALL"
  exit 1
fi

if [ ! -d "$TEMPLATE_DIR/node_modules" ]; then
  echo "❌ Error: $TEMPLATE_DIR is missing; this skill needs the docs sandbox image"
  exit 1
fi

if [ -e "$PROJECT_NAME" ]; then
  echo "❌ Error: $PROJECT_NAME already exists"
  exit 1
fi

echo "🚀 Creating new React + Vite project from the prebuilt template: $PROJECT_NAME"
mkdir "$PROJECT_NAME"
(cd "$TEMPLATE_DIR" && tar -cf - --exclude=./node_modules .) | (cd "$PROJECT_NAME" && tar -xf - --no-same-owner)
ln -s "$TEMPLATE_DIR/node_modules" "$PROJECT_NAME/node_modules"

sed -i 's/<title>.*<\/title>/<title>'"$PROJECT_NAME"'<\/title>/' "$PROJECT_NAME/index.html"

# Extract shadcn components from tarball
echo "📦 Extracting shadcn/ui components..."
tar -xzf "$COMPONENTS_TARBALL" -C "$PROJECT_NAME/src/"

echo "✅ Setup complete! You can now use Tailwind CSS and shadcn/ui in your project."
echo ""
echo "📦 Included components (40+ total):"
echo "  - accordion, alert, aspect-ratio, avatar, badge, breadcrumb"
echo "  - button, calendar, card, carousel, checkbox, collapsible"
echo "  - command, context-menu, dialog, drawer, dropdown-menu"
echo "  - form, hover-card, input, label, menubar, navigation-menu"
echo "  - popover, progress, radio-group, resizable, scroll-area"
echo "  - select, separator, sheet, skeleton, slider, sonner"
echo "  - switch, table, tabs, textarea, toast, toggle, toggle-group, tooltip"
echo ""
echo "To start developing:"
echo "  cd $PROJECT_NAME"
echo "  edit src/App.tsx, then: bash $SCRIPT_DIR/bundle-artifact.sh"
echo ""
echo "📚 Import components like:"
echo "  import { Button } from '@/components/ui/button'"
echo "  import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card'"
echo "  import { Dialog, DialogContent, DialogTrigger } from '@/components/ui/dialog'"
