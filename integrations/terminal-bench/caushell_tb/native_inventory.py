"""Optional deployment facts about commands selected by the owning shell."""
import json
from pathlib import Path, PurePosixPath
import re

LOADER_NAMES = ('LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','LD_DEBUG','LD_DEBUG_OUTPUT',
                'LD_TRACE_LOADED_OBJECTS','LD_PROFILE','LD_PROFILE_OUTPUT',
                'LD_SHOW_AUXV','LD_VERBOSE','LD_WARN','LD_TRACE_PRELINKING',
                'LD_BIND_NOW','LD_BIND_NOT','LD_ASSUME_KERNEL','LD_ORIGIN_PATH',
                'LD_USE_LOAD_BIAS','LD_DYNAMIC_WEAK','LD_HWCAP_MASK',
                'LD_PREFER_MAP_32BIT_EXEC','LD_POINTER_GUARD','GCONV_PATH',
                'GLIBC_TUNABLES','DYLD_INSERT_LIBRARIES','DYLD_LIBRARY_PATH',
                'DYLD_FRAMEWORK_PATH','DYLD_FALLBACK_LIBRARY_PATH','DYLD_ROOT_PATH')


def validate(value, image_id):
    if (not isinstance(value,dict) or set(value)!={'schema','image_id','commands'}
            or type(value['schema']) is not int or value['schema']!=1 or value['image_id']!=image_id
            or not isinstance(image_id,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id)
            or not isinstance(value['commands'],dict) or len(value['commands'])>16):
        raise ValueError('Invalid native implementation deployment contract')
    for name, row in value['commands'].items():
        if (not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.+-]{1,128}',name)
                or not isinstance(row,dict)
                or set(row) not in ({'variant','executable','closed_runtime'},
                                    {'variant','executable','closed_runtime','files'})
                or row['closed_runtime'] is not True
                or not isinstance(row['variant'],str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,63}',row['variant'])):
            raise ValueError('Native implementation lacks a closed runtime attestation')
        path = row['executable']
        if (not isinstance(path, str) or len(path) > 4096 or '\0' in path
                or not path.startswith('/') or str(PurePosixPath(path)) != path
                or '..' in PurePosixPath(path).parts or path == '/'):
            raise ValueError('Invalid native executable path')
    return value


def load(path, image_id):
    path=Path(path)
    if path.stat().st_size>65536:raise ValueError('Native manifest exceeds budget')
    return validate(json.loads(path.read_text()),image_id)


def verified_variants(inventory, frame, lookups):
    """Match the declared tool semantics to the owning shell's lookup."""
    env={v['name']:v['value'] for v in frame.get('environment',[])}
    if any(env.get(n,{}).get('status')!='absent'
           and env.get(n)!={'status':'present','value':''} for n in LOADER_NAMES):return {}
    return {
        name: row['variant']
        for name, row in inventory.get('commands', {}).items()
        if lookups.get(name) == {'kind': 'file', 'path': row['executable']}
    }
