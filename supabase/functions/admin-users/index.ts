// Accounts admin: create users, change role/outlet/permissions, reset passwords, activate/deactivate.
// Deployed with verify_jwt = true. Only an active profile with role "admin" may call it.
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const DOMAIN = "payroll.local";
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const ROLES = ["admin", "accounts", "outlet"];
const PERMS = ["attendance", "leave", "payments", "advances", "remarks"];
const cleanPerms = (p: any) => Object.fromEntries(PERMS.map((k) => [k, p?.[k] !== false]));

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
    const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    const { data: u, error: ue } = await admin.auth.getUser(token);
    if (ue || !u?.user) return json({ error: "Please sign in again." }, 401);
    const { data: me } = await admin.from("profiles").select("*").eq("id", u.user.id).maybeSingle();
    if (!me || !me.active || me.role !== "admin") return json({ error: "Only an admin can manage users." }, 403);

    const b = await req.json();
    const log = (op: string, rec: string, changes: unknown, outlet_id: string | null = null) =>
      admin.from("audit_log").insert({ user_id: me.id, username: me.username, tbl: "users", op, rec, outlet_id, changes });
    const check = async (role: string, outlet_id: string | null) => {
      if (!ROLES.includes(role)) throw new Error("Pick a user type.");
      if (role === "outlet") {
        if (!outlet_id) throw new Error("Pick the outlet for this login.");
        const { data } = await admin.from("outlets").select("id").eq("id", outlet_id).maybeSingle();
        if (!data) throw new Error("That outlet does not exist.");
      }
    };
    const pwOk = (p: string) => typeof p === "string" && p.length >= 8;

    if (b.action === "create") {
      const username = String(b.username || "").trim().toLowerCase();
      if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(username)) return json({ error: "Username: 3 to 32 letters, numbers, dots, dashes or underscores." }, 400);
      if (!pwOk(b.password)) return json({ error: "Password must be at least 8 characters." }, 400);
      const role = b.role, outlet_id = role === "outlet" ? b.outlet_id : null;
      await check(role, outlet_id);
      const { data: ex } = await admin.from("profiles").select("id").eq("username", username).maybeSingle();
      if (ex) return json({ error: "That username is taken." }, 400);
      const { data: cu, error: ce } = await admin.auth.admin.createUser({ email: `${username}@${DOMAIN}`, password: b.password, email_confirm: true, user_metadata: { username } });
      if (ce) return json({ error: ce.message }, 400);
      const prof = { id: cu.user.id, username, full_name: String(b.full_name || "").trim(), role, outlet_id, perms: cleanPerms(b.perms), active: b.active !== false };
      const { error: pe } = await admin.from("profiles").insert(prof);
      if (pe) { await admin.auth.admin.deleteUser(cu.user.id); return json({ error: pe.message }, 400); }
      if (!prof.active) await admin.auth.admin.updateUserById(cu.user.id, { ban_duration: "876000h" });
      await log("CREATE", username, { full_name: prof.full_name, role, outlet_id, perms: prof.perms, active: prof.active }, outlet_id);
      return json({ ok: true, id: cu.user.id });
    }

    const { data: target } = await admin.from("profiles").select("*").eq("id", b.id).maybeSingle();
    if (!target) return json({ error: "User not found." }, 404);

    if (b.action === "update") {
      const role = b.role ?? target.role, outlet_id = role === "outlet" ? (b.outlet_id ?? target.outlet_id) : null;
      const active = b.active ?? target.active;
      if (target.id === me.id && (role !== "admin" || !active)) return json({ error: "You cannot remove your own admin access." }, 400);
      await check(role, outlet_id);
      const upd = { full_name: String(b.full_name ?? target.full_name).trim(), role, outlet_id, perms: cleanPerms(b.perms ?? target.perms), active };
      const { error } = await admin.from("profiles").update(upd).eq("id", target.id);
      if (error) return json({ error: error.message }, 400);
      if (active !== target.active) await admin.auth.admin.updateUserById(target.id, { ban_duration: active ? "none" : "876000h" });
      const changes: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(upd)) if (JSON.stringify(v) !== JSON.stringify((target as any)[k])) changes[k] = { from: (target as any)[k], to: v };
      await log(active !== target.active ? (active ? "ACTIVATE" : "DEACTIVATE") : "UPDATE", target.username, changes, outlet_id);
      return json({ ok: true });
    }

    if (b.action === "reset_password") {
      if (!pwOk(b.password)) return json({ error: "Password must be at least 8 characters." }, 400);
      const { error } = await admin.auth.admin.updateUserById(target.id, { password: b.password });
      if (error) return json({ error: error.message }, 400);
      await log("PASSWORD_RESET", target.username, {}, target.outlet_id);
      return json({ ok: true });
    }
    return json({ error: "Unknown action." }, 400);
  } catch (e) {
    return json({ error: (e as Error).message || String(e) }, 400);
  }
});
