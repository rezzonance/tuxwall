def handle(request):
    return {"ok": True, "data": {"action": request.get("action")}}
