#!/usr/bin/env python3
"""Draw the README graphics as PNG files, dark and light.

Usage: python3 docs/graphics/source/readme-graphics.py path/to/chromium
Change the text, numbers and dates here, run it, and look at every picture. It needs Pillow and
loads the Inter typeface from Google Fonts while drawing.
"""
import io
import pathlib
import subprocess
import sys
import tempfile

from PIL import Image

DK=dict(bg='#10191f',sf='#18232b',ink='#e8f0f3',mu='#a3b4be',ln='#2e3f49',ac='#78d8bc',so='#17372f',da='#ff8a85',ds='#3c2023',wa='#f3bb55',tr='#2e3f49')
LT=dict(bg='#f1f5f6',sf='#ffffff',ink='#1b272e',mu='#53636c',ln='#c6d3d8',ac='#0f6f60',so='#e6f3ee',da='#b32b2a',ds='#fdeceb',wa='#8a5200',tr='#d2dce0')
SH='M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z'
n=0
def ic(d,s,c,w=1.8): return f'<svg aria-hidden="true" width="{s}" height="{s}" viewBox="0 0 24 24" style="flex: none; fill: none; stroke: {c}; stroke-width: {w}; stroke-linecap: round; stroke-linejoin: round"><path d="{d}"/></svg>'
def mark(s,c,w=1.8): return ic(SH+' M9 12l2 2 4-4',s,c,w)
def seg(x,y,x2,y2,c,label=None,head=True,w=4,dash=False):
    global n
    v=x==x2; L=abs(y2-y) if v else abs(x2-x); h=2*w if head else 0
    if v: d=f'M 4 0 L 4 {L-h}' if y2>y else f'M 4 {L} L 4 {h}'; l,t,W,H=x-4,min(y,y2),8,L
    else: d=f'M 0 4 L {L-h} 4' if x2>x else f'M {L} 4 L {h} 4'; l,t,W,H=min(x,x2),y-4,L,8
    a=f'role="img" aria-label="{label}"' if label else 'aria-hidden="true"'; defs=me=''
    if head:
        n+=1; i=f'dc-arrow-head-filled-{n}'; me=f' marker-end="url(#{i})"'
        defs=f'<defs><marker id="{i}" orient="auto" markerWidth="5" markerHeight="5" refX="2" refY="2" overflow="visible"><path d="M0 0 L4 2 L0 4 Z" fill="{c}" stroke="none" style="stroke: none; fill: {c}; fill: context-stroke"/></marker></defs>'
    ds='; stroke-dasharray: 10 10' if dash else ''
    return f'<svg {a} width="{W}" height="{H}" viewBox="0 0 {W} {H}" preserveAspectRatio="none" style="position: absolute; left: {l}px; top: {t}px; width: {W}px; height: {H}px; overflow: visible; fill: none; stroke: {c}; stroke-width: {w}; stroke-linecap: round; stroke-linejoin: round{ds}">{defs}<path d="{d}"{me}></path></svg>\n'
def tx(x,y,w,s,c,t,b=400,al='left',tag='div',lh=1.3,ex=''): return f'<{tag} style="position: absolute; left: {x}px; top: {y}px; width: {w}px; margin: 0; font-size: {s}px; font-weight: {b}; line-height: {lh}; color: {c}; text-align: {al}; {ex}">{t}</{tag}>\n'
def card(x,y,w,h,bg,bd,inner,ex='',bw=2): return f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; height: {h}px; box-sizing: border-box; background: {bg}; border: {bw}px solid {bd}; border-radius: 16px; {ex}">{inner}</div>\n'
def art(p,x,y,s):
    # traffic picture, 600x400 box: attacks break on the shield, visitors pass to the apps
    o=[]; cx,cy=300,200
    for i,(sy,bad) in enumerate([(30,1),(85,0),(140,1),(200,1),(262,0),(320,1),(374,1)]):
        c=p['da'] if bad else p['ac']; ey=cy+(sy-cy)*.5; ex=cx-((122 if bad else 93)**2-(ey-cy)**2)**.5
        o.append(f'<path d="M0 {sy} C110 {sy} 130 {ey:.0f} {ex} {ey:.0f}" style="fill:none;stroke:{c};stroke-width:3;opacity:.45"/>')
        for t in ((.3,.62) if bad else (.3,.62,.88)):
            q=1-t; px=3*q*t*t*130+3*q*q*t*110+t**3*ex; py=(q**3+3*q*q*t)*sy+(3*q*t*t+t**3)*ey
            o.append(f'<circle cx="{px:.0f}" cy="{py:.0f}" r="7" style="fill:{c}"/>')
        if bad:
            o.append(f'<path d="M{ex-8:.0f} {ey-8:.0f}l16 16m0 -16l-16 16" style="stroke:{c};stroke-width:5;stroke-linecap:round"/>')
    for ay in (95,200,305):
        o.append(f'<path d="M390 200 C440 200 440 {ay} 500 {ay}" style="fill:none;stroke:{p["ac"]};stroke-width:3;opacity:.6"/>')
        px=.125*390+.375*440+.375*440+.125*500; py=(200+ay)/2
        o.append(f'<circle cx="{px:.0f}" cy="{py:.0f}" r="7" style="fill:{p["ac"]}"/>')
        o.append(f'<rect x="500" y="{ay-34}" width="88" height="68" rx="12" style="fill:{p["sf"]};stroke:{p["ac"]};stroke-width:3"/><path d="M500 {ay-14}h88" style="stroke:{p["ac"]};stroke-width:3"/><circle cx="514" cy="{ay-24}" r="3.5" style="fill:{p["ac"]}"/><circle cx="526" cy="{ay-24}" r="3.5" style="fill:{p["ac"]}"/><path d="M516 {ay+4}h56M516 {ay+18}h36" style="stroke:{p["mu"]};stroke-width:4;stroke-linecap:round;opacity:.6"/>')
    o.append(f'<circle cx="{cx}" cy="{cy}" r="92" style="fill:{p["so"]};stroke:{p["ac"]};stroke-width:4"/><g transform="translate({cx-60} {cy-60}) scale(5)" style="fill:none;stroke:{p["ac"]};stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round"><path d="{SH} M9 12l2 2 4-4"/></g>')
    return f'<svg role="img" aria-label="Attacks break on the Aegis shield while visitors pass through to your apps" viewBox="0 0 600 400" width="{600*s:.0f}" height="{400*s:.0f}" style="position: absolute; left: {x}px; top: {y}px">{"".join(o)}</svg>\n'
def banner(p):
    return (f'<div style="position: absolute; left: 64px; top: 92px; display: flex; align-items: center; gap: 18px">{mark(76,p["ac"])}<h1 style="margin: 0; font-size: 68px; font-weight: 700; line-height: 1; letter-spacing: -0.02em; color: {p["ink"]}">Aegis WAF</h1></div>'
     +tx(64,198,560,38,p['ink'],'The free, self-hosted web firewall your AI agent can run.',600,lh=1.22)
     +art(p,684,16,.92))
def social(p):
    return (f'<div style="position: absolute; left: 72px; top: 176px; display: flex; align-items: center; gap: 18px">{mark(84,p["ac"])}<h1 style="margin: 0; font-size: 76px; font-weight: 700; line-height: 1; letter-spacing: -0.02em; color: {p["ink"]}">Aegis WAF</h1></div>'
     +tx(72,292,560,38,p['ink'],'The free, self-hosted web firewall your AI agent can run.',600,lh=1.2)
     +tx(72,412,560,26,p['mu'],'Open source. Runs on your own machine.')
     +art(p,664,126,.97))
def agent(p):
    o=tx(64,48,1150,44,p['ink'],'Your AI agent keeps watch, and tests before it acts.',700,tag='h1',lh=1.1,ex='letter-spacing: -0.015em')
    o+=tx(64,106,1150,24,p['mu'],'Example: someone starts guessing passwords on one of your apps.')
    X=[64,364,664,964]; Y=176; W=252; H=268
    st=[('M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6','Sees it','56 guesses a minute on one app, most from one address.'),
        ('M9 3h6 M10 3v6l-5.5 9.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3 M7.5 15h9','Tests a fix','A dry run shows what the change would block. Nothing is live yet.'),
        ('M13 2 4 14h7l-1 8 9-12h-7l1-8Z','Applies it','The new login limit starts working within seconds.'),
        ('M4 12.5l5 5L20 6.5','Checks','Guesses are blocked and your visitors still get in.')]
    for i in range(3): o+=seg(X[i]+W,Y+H//2,X[i+1]-1,Y+H//2,p['ac'],f'From {st[i][1]} to {st[i+1][1]}')
    cx,tx2=X[3]+W//2,X[1]+W//2; yb=Y+H+44
    o+=seg(cx,Y+H,cx,yb,p['wa'],head=False,dash=True)+seg(cx,yb,tx2,yb,p['wa'],head=False,dash=True)+seg(tx2,yb,tx2,Y+H+1,p['wa'],'From Checks back to Tests a fix, if something is wrong',dash=True)
    for x,(d,t,s) in zip(X,st):
        hot=t=='Tests a fix'
        o+=card(x,Y,W,H,p['so'] if hot else p['sf'],p['ac'] if hot else p['ln'],f'{ic(d,44,p["ac"])}<span style="font-size: 20px; line-height: 1.35; color: {p["mu"]}"><b style="font-size: 28px; line-height: 1.5; color: {p["ink"]}">{t}</b><br>{s}</span>','padding: 24px 20px; display: flex; flex-direction: column; gap: 10px')
    o+=tx(540,yb+12,500,22,p['wa'],'Something wrong? Go back to the last version.',600,'center')
    o+=f'<div style="position: absolute; left: 64px; top: 566px; width: 1152px; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 32px; font-size: 21px; line-height: 1.35; color: {p["ink"]}">'
    for a in ('Untested protection changes are refused.','Every change is written down, with who made it.','Works with your own agent, through MCP.'):
        o+=f'<div style="display: flex; gap: 12px; align-items: flex-start">{mark(28,p["ac"],2)}<span>{a}</span></div>'
    return o+'</div>'
def request(p):
    o=tx(64,48,1150,44,p['ink'],'Visitors get in. Attacks stop at the door.',700,tag='h1',lh=1.1,ex='letter-spacing: -0.015em')
    A,B=224,434
    o+=seg(364,A,459,A,p['ac'],'From Visitor to Aegis')+seg(820,A,915,A,p['ac'],'From Aegis to Your app, allowed')
    o+=seg(364,B,459,B,p['da'],'From Attacker to Aegis')+seg(820,B,915,B,p['da'],'From Aegis to Blocked, refused')
    def c(x,y,bg,bd,t,s,code=''):
        cd=f'<br><span style="font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 19px; color: {p["ink"]}">{code}</span>' if code else ''
        return card(x,y-78,300,156,bg,bd,f'<span style="font-size: 20px; line-height: 1.4; color: {p["mu"]}"><b style="font-size: 28px; color: {p["ink"]}">{t}</b><br>{s}{cd}</span>','padding: 16px 22px; display: flex; align-items: center')
    o+=c(64,A,p['sf'],p['ln'],'Visitor','Opens a photo album','GET /photos')
    o+=c(64,B,p['ds'],p['da'],'Attacker','Tries to slip in a script','GET /?q=&lt;script&gt;…')
    li=''.join(f'<span style="display: block; padding: 11px 0; border-top: 1px solid {p["ln"]}">{q}</span>' for q in ('Is the request valid?','Is this visitor allowed in?','Too many requests at once?','Does it look like an attack?','Does it break your own rules?'))
    o+=card(460,132,360,394,p['so'],p['ac'],f'{mark(48,p["ac"])}<b style="font-size: 30px; line-height: 1; color: {p["ink"]}">Aegis</b><span style="flex-basis: 100%; font-size: 21px; line-height: 1.35; color: {p["ink"]}">{li}</span>','padding: 24px 22px; display: flex; flex-wrap: wrap; align-content: center; align-items: center; gap: 14px 12px',3)
    o+=c(916,A,p['sf'],p['ac'],'Your app','Answers as usual. It never sees the attack.')
    o+=c(916,B,p['ds'],p['da'],'Blocked','Logged with the reason:<br>rule 941100, script attack')
    return o+tx(64,556,1152,22,p['mu'],'Both show up in the live view, for you and for your agent.',400,'center')
def results(p):
    o=tx(64,44,1150,44,p['ink'],'Measured, including where it falls short',700,tag='h1',lh=1.1,ex='letter-spacing: -0.015em')
    R=[('97.2%','of attack tests blocked','656 of 675','Goal: 90% or more',97.2,90,p['ac']),('5.0%','of harmless test requests blocked','7 of 141','Goal: 5% or less',4.96*8,5*8,p['ac']),('5.6%','false alarms on everyday requests','32 of 567','Goal: 3% or less. Not there yet',5.6*8,3*8,p['wa']),('0.45 ms','added to each request','1.03 ms without, 1.47 with','Small requests, one PC',None,None,p['ac'])]
    for i,(v,t,s,g,b,m,c) in enumerate(R):
        x=64+i*296
        if b is None: bar=''.join(f'<span style="display: block; height: 8px; margin-bottom: 4px; border-radius: 4px; width: {w}%; background: {k}"></span>' for w,k in((70,p['mu']),(100,c)))
        else: bar=f'<span style="display: block; position: relative; height: 12px; margin: 4px 0; border-radius: 6px; background: {p["tr"]}"><span style="position: absolute; left: 0; top: 0; height: 12px; border-radius: 6px; width: {b:.1f}%; background: {c}"></span><span style="position: absolute; left: {m}%; top: -6px; width: 4px; height: 24px; margin-left: -2px; background: {p["ink"]}"></span></span>'
        o+=f'<div style="position: absolute; left: {x}px; top: 122px; width: 264px"><div style="font-size: 58px; font-weight: 700; line-height: 1; letter-spacing: -0.02em; color: {c}">{v}</div><div style="margin-top: 10px; height: 56px; font-size: 21px; font-weight: 600; line-height: 1.3; color: {p["ink"]}">{t}</div><div style="margin: 14px 0; height: 20px">{bar}</div><div style="font-size: 18px; line-height: 1.4; color: {p["mu"]}">{s}<br>{g}</div></div>\n'
    return o+tx(64,378,1152,18,p['mu'],'Default protection. Accuracy tested December\u00a023,\u00a02026 with GoTestWAF and our own set of everyday requests. Speed tested October\u00a025,\u00a02026.')
OUT = pathlib.Path(__file__).resolve().parent.parent
GRAPHICS = [('banner', banner, 400), ('agent-loop', agent, 650), ('request-path', request, 620), ('results', results, 450), ('social-preview', social, 640)]
HEAD = ('<!doctype html><meta charset="utf-8"><link rel="stylesheet" '
        'href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap"><style>body{margin:0}</style>')


def draw(browser, name, body, palette, height, scale):
    """Render one graphic and save it with a small palette."""
    page = (f'{HEAD}<div style="position: relative; width: 1280px; height: {height}px; overflow: hidden; background: {palette["bg"]}; '
            f'color: {palette["ink"]}; font-family: Inter, system-ui, sans-serif">{body}</div>')
    with tempfile.TemporaryDirectory() as folder:
        source, shot = pathlib.Path(folder, 'page.html'), pathlib.Path(folder, 'shot.png')
        source.write_text(page, encoding='utf-8')
        subprocess.run([browser, '--headless', '--hide-scrollbars', f'--force-device-scale-factor={scale}', f'--window-size=1280,{height}',
                        '--virtual-time-budget=5000', f'--screenshot={shot}', source.as_uri()], check=True, capture_output=True, timeout=60)
        image = Image.open(io.BytesIO(shot.read_bytes())).convert('RGB')
    image.quantize(128, dither=Image.Dither.NONE).save(OUT / f'{name}.png', optimize=True)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for name, build, height in GRAPHICS:
        if name == 'social-preview':
            draw(sys.argv[1], name, build(DK), DK, height, 1)
            continue
        draw(sys.argv[1], f'{name}-dark', build(DK), DK, height, 2)
        draw(sys.argv[1], f'{name}-light', build(LT), LT, height, 2)


if __name__ == '__main__':
    main()
