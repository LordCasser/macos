#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a hardware-required VideoToolbox run against its moving luma bars."""
import argparse
import json
from pathlib import Path
import re
import subprocess


def run(file, log, force=None):
    data=log.read_text()
    def fields(line):
        return {k:int(v) for k,v in re.findall(r"\b(\w+)=(-?\d+)",line)}
    def require(ok, reason):
        if not ok:
            raise ValueError(reason)
    rc,w,h,n=map(int,re.search(r"create=(-?\d+) (\d+)x(\d+) n=(\d+)",data).groups())
    require(rc==0 and n>0 and n<=900 and 128<=w<=4096 and 128<=h<=4096, "unverified create")
    end=fields(next(v for v in data.splitlines() if v.startswith('finish=')))
    require(end["hardware"]==1 and end["finish"]==0 and end["errors"]==0 and
            n==end["received"]==end["sent"] and end["bytes"]==file.stat().st_size,
            "VT hardware property, callbacks, timestamps or byte count")
    snapshots=[fields(v) for v in data.splitlines() if v.startswith("GK3AVC ")]
    require(len(snapshots)>=2,"need before and after board counters")
    first,last=snapshots[0],snapshots[-1]
    for key in ("submitted","in","pic"):
        require(last[key]-first[key]==n,f"unexpected {key} count")
    require(last["bytes"]>first["bytes"] and first["errors"]==last["errors"] and
            not last["arp"] and last["up"],"CB15 release or encoder error")
    def sessions(line):
        return list(map(int,re.search(r"sessions=(\d+)/(\d+)",line).groups()))
    counts=[sessions(v) for v in data.splitlines() if v.startswith("GK3AVC ")]
    require(counts[-1][0]==counts[-1][1] and counts[-1][0]>counts[0][0], "session owner")
    info=json.loads(subprocess.check_output(["ffprobe","-v","error","-f","h264","-i",str(file),
        "-show_entries","stream=codec_name,width,height,pix_fmt,color_range:frame=pict_type,key_frame","-of","json"],timeout=30))
    s,=info["streams"]
    require((s["codec_name"],s["width"],s["height"])==("h264",w,h),"unexpected coded dimensions")
    types="".join(v["pict_type"] for v in info["frames"])
    require(len(types)==n and types.startswith("I") and set(types)<=set("IP"),"frame order or type")
    require(n<4 or "P" in types,"expected inter prediction")
    keys=[j for j,f in enumerate(info["frames"]) if f["key_frame"]]
    require(keys and keys[0]==0 and len(keys)==end["idr"],"IDR count or first picture")
    require(bool(end["forced"])==(force is not None),"unexpected or missing forced IDR, check --force")
    if force is not None:
        require(0<=force<n and force in keys and types[force]=="I", "forced frame not independently decodable")
        counters=[tuple(map(int,m)) for m in re.findall(r"^GK3AVC .*? keys=(\d+)/(\d+)/(\d+)",data,re.M)]
        require(len(counters)==len(counts) and counters[-1][0]>counters[0][0] and
                all(counters[-1][j]-counters[0][j]==1 for j in (1,2)),
                "expected one force request and one HFI command")
    expected_range={34323076:"tv",34323066:"pc"}.get(last["fmt"])  # 420v/420f printed as hex
    require(expected_range and s.get("color_range")==expected_range,"range disagrees with submitted IOSurface")
    pix=s["pix_fmt"]
    require(pix in ("yuv420p","yuvj420p"), "unsupported output depth")
    yerr=cerr=0
    with subprocess.Popen(["ffmpeg","-v","error","-xerror","-hwaccel","none","-c:v","h264",
           "-f","h264","-i",str(file),"-pix_fmt",pix,"-f","rawvideo","-"],
           stdout=subprocess.PIPE) as dec:
        try:
            for j in range(n):
                buf=dec.stdout.read(w*h*3//2)
                require(len(buf)==w*h*3//2,"short frame")
                # Sample eight central regions per row, avoiding chroma / transform edges.
                for k in range(8):
                    x=(2*k+1)*w//16
                    v=24+28*((j+k)%8)
                    for row in (h//8,h//3,h//2,2*h//3,7*h//8):
                        pos=row*w+x
                        yerr=max(yerr,abs(sum(buf[pos-4:pos+4])/8-v))
                cerr=max(cerr,max(abs(b-128) for b in buf[w*h::997]))
            require(not dec.stdout.read(1) and dec.wait(timeout=10)==0, "extra frame or decoder error")
        finally:
            if dec.poll() is None:
                dec.kill()
    require(yerr<10 and cerr<12,f"rotation, stale frames, or luma/chroma mismatch {yerr}/{cerr}")
    print(f"PASS AVC VT hardware=1 {w}x{h} frames={n} I={types.count('I')} P={types.count('P')} "
          f"Ymax={yerr:g} UVmax={cerr} size={end['bytes']} range={expected_range} force={force} arp=0")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("stream",type=Path)
    p.add_argument("log",type=Path)
    p.add_argument("--force",type=int,help="zero-based frame requested as an IDR")
    args=p.parse_args()
    run(args.stream,args.log,args.force)
