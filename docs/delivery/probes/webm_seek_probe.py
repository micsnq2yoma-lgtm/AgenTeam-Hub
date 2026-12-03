import array
import json
import math
import pathlib
import shutil
import subprocess
import tempfile
import wave

root=pathlib.Path(__file__).resolve().parent
ffmpeg=shutil.which('ffmpeg')
ffprobe=shutil.which('ffprobe')
if not ffmpeg or not ffprobe:
    raise SystemExit('probe_tool_unavailable')
def run(args):
    try:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={},timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit('probe_command_unavailable_or_timed_out') from None
    return p.returncode,p.stdout
def decode(path,start=None,duration=None,mode='input'):
    args=[ffmpeg,'-hide_banner','-loglevel','error','-nostdin','-xerror','-max_alloc','33554432','-filter_threads','1','-filter_complex_threads','1','-threads','1','-protocol_whitelist','file','-format_whitelist','matroska','-f','matroska','-probesize','1048576','-analyzeduration','5000000']
    if mode=='timestamp': args+=['-seek_timestamp','1']
    if start is not None: args+=['-ss',f'{start:.3f}']
    args+=['-i',str(path),'-map','0:a:0','-vn','-sn','-dn']
    if mode=='input_reset': args+=['-af','asetpts=N/SR/TB']
    if duration is not None: args+=['-t',f'{duration:.3f}']
    args+=['-ac','1','-ar','16000','-c:a','pcm_s16le','-threads','1','-map_metadata','-1','-f','s16le','pipe:1']
    code,data=run(args)
    return code,array.array('h',data)
def alignment(full,piece,expected):
    # Numeric error only. Avoid the seek's initial decoder/filter transients.
    points=list(range(512,min(2560,len(piece)-512),8))
    if not points: return None
    scores=[]
    for shift in range(-512,513):
        if expected+shift+points[0]<0 or expected+shift+points[-1]>=len(full): continue
        score=sum(abs(full[expected+shift+i]-piece[i]) for i in points)/len(points)
        scores.append((score,shift))
    score,shift=min(scores)
    return {'best_shift_samples':shift,'mean_absolute_error':round(score,3)}
out=[]
with tempfile.TemporaryDirectory(prefix='l4-webm-') as td:
    temp=pathlib.Path(td)
    for rate in [16000,48000]:
        frames=round(rate*12.25125)
        data=array.array('h',(int(8000*math.sin(2*math.pi*(330*n/rate+12*(n/rate)**2))) for n in range(frames)))
        src=temp/f'{rate}.wav'; dst=temp/f'{rate}.webm'
        with wave.open(str(src),'wb') as f:
            f.setparams((1,2,rate,frames,'NONE','not compressed')); f.writeframes(data.tobytes())
        code,_=run([ffmpeg,'-hide_banner','-loglevel','error','-nostdin','-i',str(src),'-c:a','libopus','-threads','1',str(dst)])
        meta_code,meta=run([ffprobe,'-v','error','-show_entries','stream=start_time,sample_rate:format=start_time','-of','json',str(dst)])
        full_code,full=decode(dst)
        for mode in ['input','timestamp','input_reset']:
            chunks=[]; statuses=[]; align=[]
            for i in range(14):
                status,piece=decode(dst,i,1,mode)
                statuses.append(status); chunks.append(len(piece))
                if i in [1,5,8,12]: align.append({'offset_s':i,**(alignment(full,piece,i*16000) or {})})
            out.append({'input_rate':rate,'mode':mode,'full_samples':len(full),'chunk_samples':chunks,'total_chunk_samples':sum(chunks),'all_exit_zero':code==meta_code==full_code==0 and all(x==0 for x in statuses),'time_metadata':json.loads(meta),'alignment':align})
(root/'webm-seek-results.json').write_text(json.dumps(out,indent=2))
print(json.dumps(out,indent=2))
