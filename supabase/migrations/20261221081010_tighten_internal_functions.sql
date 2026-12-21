-- Internal helpers are only called from other functions, never by users directly.
revoke execute on function public.ensure_month(text, text) from authenticated;
revoke execute on function public.audit_trg() from authenticated;
