#!/usr/bin/env bash
# Rebuilds the trailer and publishes it to the README and the landing page.
# Needs ffmpeg, Python with Pillow, Node with `playwright`, and vidcapture.
set -euo pipefail
cd "$(dirname "$0")"
node chat.cjs 5 9 chat_full.mp4      # the whole conversation, still (the hook)
node chat.cjs 0 5.2 chat_send.mp4    # the messages arriving
python3 -I term.py ask.json term_ask.mp4
python3 -I term.py server.json term_server.mp4
rm -f trailer.mp4 trailer.web.mp4 trailer.poster.png trailer.gif
vidcapture render trailer.json --web --poster 2.2s --gif
cp trailer.web.mp4 ../../site/public/trailer.mp4
ffmpeg -loglevel error -y -i trailer.poster.png -vf scale=1280:-1 -q:v 4 ../../site/public/poster.jpg
cp trailer.gif ../trailer.gif
