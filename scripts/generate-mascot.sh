#!/bin/sh
# Requires Chafa (macOS: brew install chafa) and Pillow (`python3 -m pip install Pillow`).
# Assets are embedded in the binary. Keep mascot.rs dimensions in sync with --size.
set -eu
cd "$(dirname "$0")/.."
command -v chafa >/dev/null 2>&1 || {
    echo 'Chafa is required to regenerate the mascot.' >&2
    exit 1
}
python3 - <<'PY'
from PIL import Image, ImageDraw, ImageOps

source = Image.open("docs/assets/kraken.png").convert("L")
source = source.point(lambda value: 255 if value < 128 else 0)
bounds = source.getbbox()
if bounds is None:
    raise SystemExit("kraken logo contains no pixels below the luminance threshold")
logo = source.crop(bounds).resize((48, 48), Image.Resampling.LANCZOS)
logo = logo.point(lambda value: 0 if value > 140 else 255)
circle = Image.new("L", (48, 48), 0)
ImageDraw.Draw(circle).ellipse((0.5, 0.5, 46.5, 46.5), fill=255)
logo = Image.composite(logo, Image.new("L", (48, 48), 255), circle)
logo = ImageOps.invert(logo).resize((192, 192), Image.Resampling.NEAREST)
logo.save("docs/assets/mascot-tui-pixel.png")
PY
chafa --polite on --format symbols --symbols space+solid+vhalf --size 24x12 --stretch \
    --colors full --animate off --probe off --optimize 0 --work 9 \
    docs/assets/mascot-tui-pixel.png > docs/assets/mascot-color.ansi
chafa --polite on --format symbols --symbols space+solid+vhalf --size 24x12 --stretch \
    --colors none --animate off --probe off --optimize 0 --work 9 \
    --preprocess off \
    docs/assets/mascot-tui-pixel.png > docs/assets/mascot-mono.txt
