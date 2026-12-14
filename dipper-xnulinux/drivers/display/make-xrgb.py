#!/usr/bin/env python3
"""Fit a private image to the Xiaomi Mi 8 display with no crop or stretching."""
import argparse
from pathlib import Path
from PIL import Image, ImageOps

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    p.add_argument("raw",type=Path)
    a=p.parse_args()
    with Image.open(a.image, formats=("PNG","JPEG","WEBP")) as opened:
        if opened.width*opened.height>20_000_000 or getattr(opened,"n_frames",1)!=1:
            raise ValueError("expected one still <= 20 megapixels")
        picture=ImageOps.contain(ImageOps.exif_transpose(opened).convert("RGBA"),(1080,2248),
                                 Image.Resampling.LANCZOS)
    canvas=Image.new("RGB",(1080,2248),(14,14,14))
    canvas.paste(picture,((1080-picture.width)//2,(2248-picture.height)//2),picture)
    blue, green, red=canvas.getchannel("B"),canvas.getchannel("G"),canvas.getchannel("R")
    raw=Image.merge("RGBA",(blue,green,red,Image.new("L",canvas.size,0))).tobytes()
    assert len(raw)==9_711_360 and not any(raw[3::4])
    with a.raw.open("xb") as f:
        f.write(raw)
    print("Verified 1080 x 2248 BGRX, 9,711,360 bytes")

if __name__ == "__main__":
    main()

