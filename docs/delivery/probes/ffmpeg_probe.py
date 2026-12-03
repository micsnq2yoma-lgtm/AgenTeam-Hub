import array
import json
import math
import pathlib
import platform
import shutil
import subprocess
import tempfile
import wave

root = pathlib.Path(__file__).resolve().parent
ffmpeg = shutil.which('ffmpeg')
if not ffmpeg:
    raise SystemExit('probe_tool_unavailable')

def run(args):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit('probe_command_unavailable_or_timed_out') from None
    return p.returncode, p.stdout

version_code, version_output = run([ffmpeg, '-version'])
if version_code != 0 or not version_output:
    raise SystemExit('probe_version_unavailable')
results = {'platform': platform.system(), 'version': version_output.decode('utf-8', errors='replace').splitlines()[0], 'cases': []}

def cmd(path, demuxer, offset=None, duration=None, seek_mode='input'):
    args = [ffmpeg, '-hide_banner', '-loglevel','error','-max_alloc','33554432','-nostdin','-xerror','-filter_threads','1','-filter_complex_threads','1','-threads','1','-protocol_whitelist','file','-format_whitelist',demuxer,'-f',demuxer,'-probesize','1048576','-analyzeduration','5000000']
    if demuxer == 'mov': args += ['-enable_drefs','0','-use_absolute_path','0']
    if seek_mode=='input_timestamp': args += ['-seek_timestamp','1']
    if seek_mode in ('input_copyts','input_copyts_zero'): args += ['-copyts']
    if seek_mode=='input_copyts_zero': args += ['-start_at_zero']
    if offset is not None and seek_mode.startswith('input'): args += ['-ss',str(offset)]
    args += ['-i',str(path),'-map','0:a:0','-vn','-sn','-dn']
    if offset is not None and seek_mode=='output': args += ['-ss',str(offset)]
    if seek_mode=='samples': args += ['-af',f'aresample=16000,atrim=start_sample={round(offset*16000)}:end_sample={round((offset+duration)*16000)},asetpts=PTS-STARTPTS']
    if duration is not None: args += ['-t',str(duration)]
    return args + ['-ac','1','-ar','16000','-c:a','pcm_s16le','-threads','1','-map_metadata','-1','-f','s16le','pipe:1']

with tempfile.TemporaryDirectory(prefix='l4-media-') as temp:
    work = pathlib.Path(temp)
    source = work/'source.wav'
    frames = 52020
    pcm = array.array('h')
    for n in range(frames):
        pcm.extend((0, int(8000*math.sin(2*math.pi*(440*n/16000 + 50*(n/16000)**2)))))
    with wave.open(str(source),'wb') as f:
        f.setparams((2,2,16000,frames,'NONE','not compressed'))
        f.writeframes(pcm.tobytes())
    for ext,codec,demuxer in [('wav','pcm_s16le','wav'),('mp3','libmp3lame','mp3'),('ogg','libopus','ogg'),('m4a','aac','mov'),('webm','libopus','matroska'),('flac','flac','flac')]:
        dest=work/('encoded.'+ext)
        rc,_=run([ffmpeg,'-hide_banner','-loglevel','error','-nostdin','-i',str(source),'-c:a',codec,'-threads','1',str(dest)])
        full_rc,full=run(cmd(dest,demuxer))
        pieces=[]; statuses=[]
        for offset in range(5):
            code,data=run(cmd(dest,demuxer,offset,1))
            statuses.append(code); pieces.append(data)
        values=array.array('h',full)
        alternatives = {}
        for mode in ['output','samples','input_timestamp','input_copyts','input_copyts_zero']:
            alt = [run(cmd(dest,demuxer,n,1,mode)) for n in range(5)]
            alternatives[mode] = {'rc':[x[0] for x in alt], 'samples':[len(x[1])//2 for x in alt], 'sample_count_equal':sum(len(x[1]) for x in alt)==len(full),'byte_exact_continuity':b''.join(x[1] for x in alt)==full}
        results['cases'].append({'format':ext,'encode_ok':rc==0,'full_rc':full_rc,'chunk_rc':statuses,'samples_full':len(full)//2,'samples_chunks':[len(x)//2 for x in pieces], 'sample_count_equal':sum(map(len,pieces))==len(full),'byte_exact_continuity':b''.join(pieces)==full,'right_only_audible':bool(values) and max(map(abs,values))>1000,'tail_moov': (dest.read_bytes().find(b'moov')>dest.read_bytes().find(b'mdat')) if ext=='m4a' else None,'alternatives':alternatives})
(root/'ffmpeg-probe-results.json').write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2))
