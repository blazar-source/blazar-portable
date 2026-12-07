import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from portable.mail_module import REVIEWED

for line in sys.stdin:
    request=json.loads(line)
    if "id" not in request:continue
    method=request.get("method")
    if method=="initialize":
        result={"protocolVersion":request["params"]["protocolVersion"],"capabilities":{"tools":{}},
                "serverInfo":{"name":"synthetic-mail-fixture","version":"1"}}
    elif method=="tools/list":
        result={"tools":[{"name":name,"description":"Synthetic fixture","inputSchema":schema} for name,schema in REVIEWED.items()]}
    elif method=="tools/call":
        args=request["params"]["arguments"]
        name=request["params"]["name"]
        valid=args.get("account")=="fixture" and name in REVIEWED
        if name=="get_email":
            valid=valid and args.get("markRead") is False and args.get("format")=="text"
        data={"ok":valid,"fixture":True,"operation":name}
        result={"isError":not valid,"content":[{"type":"text","text":json.dumps(data)}],"structuredContent":data}
    else:
        result={}
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}),flush=True)
