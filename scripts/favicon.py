#!/usr/bin/env python3
"""Generate internal/web/static/favicon.svg: a symmetric spider web whose
strands fade from light blue at the hub to dark blue at the rim.

Usage: python3 scripts/favicon.py > internal/web/static/favicon.svg
"""
import math

SIZE = 64
C = SIZE / 2          # hub
R = 30                # rim radius (to the spoke tips)
SPOKES = 8
RINGS = 4
SAG = 0.16            # how far each strand droops toward the hub (fraction of radius)


def pt(r, k):
    a = -math.pi / 2 + 2 * math.pi * k / SPOKES
    return C + r * math.cos(a), C + r * math.sin(a)


def f(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


parts = []
for k in range(SPOKES):
    x, y = pt(R, k)
    parts.append(f"M{f(C)} {f(C)}L{f(x)} {f(y)}")

for i in range(1, RINGS + 1):
    r = R * i / (RINGS + 0.15)
    x0, y0 = pt(r, 0)
    d = [f"M{f(x0)} {f(y0)}"]
    for k in range(SPOKES):
        x1, y1 = pt(r, k + 1)
        # control point: midway along the chord, pulled toward the hub
        mid = r * math.cos(math.pi / SPOKES) * (1 - SAG)
        a = -math.pi / 2 + 2 * math.pi * (k + 0.5) / SPOKES
        cx, cy = C + mid * math.cos(a), C + mid * math.sin(a)
        d.append(f"Q{f(cx)} {f(cy)} {f(x1)} {f(y1)}")
    parts.append("".join(d) + "Z")

print(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}">
<defs><radialGradient id="g" gradientUnits="userSpaceOnUse" cx="{f(C)}" cy="{f(C)}" r="{R}">
<stop offset="0" stop-color="#bfe6ff"/><stop offset=".45" stop-color="#3a8fe0"/><stop offset="1" stop-color="#0e3192"/>
</radialGradient></defs>
<path d="{''.join(parts)}" fill="none" stroke="url(#g)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
<circle cx="{f(C)}" cy="{f(C)}" r="2.6" fill="#e6f5ff"/>
</svg>''')
