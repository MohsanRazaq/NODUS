
import os,re
from datetime import datetime

SENSITIVE_FLAGS={
    "--password", "-p", "--passwd", "--pass",
    "--api-key", "--apikey", "--api_key",
    "--token", "--auth-token", "--access-token", "--secret", "--key",
}
SENSITIVE_KEY_PATTERN = re.compile(
    r"^(.*?(?:password|passwd|pass|api[-_]?key|token|secret|auth))(=(.+))?$",
    re.IGNORECASE,
)

BEARER_PATTERN = re.compile(r"(Bearer\s+)\S+", re.IGNORECASE)

def parse_proc_status(pid):
    metadata = {
        "PID": int(pid),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Name:"):
                    metadata["Name"] = line.partition(":")[2].strip()

                elif line.startswith("State:"):
                    metadata["State"] = line.split()[1]

                elif line.startswith("Uid:"):
                    parts = line.split()
                    metadata["Uids"] = [int(x) for x in parts[1:]]

                elif line.startswith("PPid:"):
                    metadata["PPID"] = int(line.split()[1])

        with open(f"/proc/{pid}/statm", "r", encoding="utf-8") as f:
            statm_parts = f.read().split()
            page_size = os.sysconf("SC_PAGE_SIZE")

            metadata["vm_size_bytes"] = int(statm_parts[0]) * page_size
            metadata["rss_bytes"] = int(statm_parts[1]) * page_size

        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            stat_data = f.read()
            closing_bracket = stat_data.rfind(")")
            rem_fields = stat_data[closing_bracket + 2:].split()

            metadata["starttime_ticks"] = int(rem_fields[19])
            metadata["cpu_user_ticks"] = int(rem_fields[11])
            metadata["cpu_system_ticks"] = int(rem_fields[12])

            metadata["process_identity"] = (
                int(pid),
                metadata["starttime_ticks"]
            )

        return metadata

    except (OSError, ValueError, IndexError):
        return None
    
    
def redact_cmdline(cmdline):
    if not cmdline:
        return []
    
    redacted=[]
    redact_next=False
    
    for arg in  cmdline:
        if not isinstance(arg,str):
            redacted.append(str(arg))
            redact_next=False
            continue
        if redact_next:
            redacted.append("[REDACTED]")
            redact_next=False
            continue
        lower_arg=arg.lower()
        if lower_arg in SENSITIVE_FLAGS:
            redacted.append(arg)
            redact_next=True
            continue
        
        match=SENSITIVE_KEY_PATTERN.match(arg)
        if match and match.group(2) is not None:
            key_part=match.group(1)
            redacted.append(f"{key_part}=[Redacted]")
            continue
        
        cleaned=BEARER_PATTERN.sub(r"\1[REDACTED]",arg)
        redacted.append(cleaned)
        
    return redacted
def read_process_execution(pid):
        data={'exe_path': None,'cmdline':[],'errors':{}}
        
        try:
            data['exe_path']=(os.readlink(f'/proc/{pid}/exe'))
        except (FileNotFoundError,ProcessLookupError):
            data["exe_path"]=None
            data["errors"]['exec']="not found/incomplete"
        except PermissionError:
            data["exe_path"]=None
            data["errors"]['exec']="permission  not granted"
            
            
        try:
            with open(f'/proc/{pid}/cmdline','rb') as f:
                raw=f.read()
                if raw==b'':
                    data["cmdline"]=[]
                    
                else:
                    data["cmdline"]=[p.decode('utf-8',errors='replace') for p in raw.rstrip(b'\x00').split(b"\x00")]
                    

                
        except (FileNotFoundError, ProcessLookupError):
            data["errors"]['cmdline']="not found/incomplete"
            data["cmdline"]=[]   
        except PermissionError:
            data["errors"]['cmdline']="permission not granted"
            
        return data

def get_snapshot():
    processes = []
    unreadable_pids = set()

    try:
        proc_entries = os.listdir("/proc")

        for item in proc_entries:
            if not item.isdigit():
                continue

            proc_data = parse_proc_status(item)

            if proc_data is None:
                unreadable_pids.add(int(item))
            else:
                exec_info = read_process_execution(int(item))
                proc_data["exe_path"] = exec_info["exe_path"]
                proc_data["cmdline"] = exec_info["cmdline"]
                proc_data["exec_errors"] = exec_info["errors"]
                processes.append(proc_data)

    except OSError:
        return {
            "processes": processes,
            "unreadable_pids": unreadable_pids,
            "complete": False,
        }

    return {
        "processes": processes,
        "unreadable_pids": unreadable_pids,
        "complete": True,
    }
