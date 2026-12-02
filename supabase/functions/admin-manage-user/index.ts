import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const PRINCIPAL_ADMIN_EMAIL = "medhat.yassen@gmail.com";
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
function parseDate(value: unknown, field: string): string | null {
  if (value === null || value === undefined || value === "") return null;
  const ms = Date.parse(String(value));
  if (!Number.isFinite(ms)) throw new Error(`Invalid ${field}.`);
  return new Date(ms).toISOString();
}
function validRange(from: string | null, until: string | null, label: string) {
  if (from && until && Date.parse(until) <= Date.parse(from)) throw new Error(`${label} expiry must be after its start date.`);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return response({ error: "Method not allowed" }, 405);
  try {
    const url = Deno.env.get("SUPABASE_URL"), anon = Deno.env.get("SUPABASE_ANON_KEY"), service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anon || !service) return response({ error: "Server configuration missing." }, 500);
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) return response({ error: "Unauthorized" }, 401);
    const caller = createClient(url, anon, { global: { headers: { Authorization: authHeader } }, auth: { autoRefreshToken: false, persistSession: false } });
    const { data: authData, error: authError } = await caller.auth.getUser();
    if (authError || !authData.user || (authData.user.email || "").toLowerCase() !== PRINCIPAL_ADMIN_EMAIL) return response({ error: "Only the primary Beitna administrator can manage accounts." }, 403);
    const admin = createClient(url, service, { auth: { autoRefreshToken: false, persistSession: false } });
    const actorId = authData.user.id;
    const { data: actorAccess, error: accessErr } = await admin.from("user_access").select("status,valid_from,valid_until").eq("user_id", actorId).maybeSingle();
    if (accessErr) return response({ error: accessErr.message }, 500);
    const now = Date.now();
    if (!actorAccess || actorAccess.status !== "ACTIVE" || (actorAccess.valid_from && Date.parse(actorAccess.valid_from) > now) || (actorAccess.valid_until && Date.parse(actorAccess.valid_until) <= now)) return response({ error: "Primary administrator account is not active or has no access record." }, 403);

    const body = await req.json();
    const action = String(body.action || "");
    const allowedRoles = new Set(["ADMIN", "SHOPPING_SHORTAGES", "KITCHEN", "PENDING"]);
    const audit = async (householdId: string | null, targetId: string, actionName: string, details: Record<string, unknown>) => {
      const { error } = await admin.from("account_activity_logs").insert({ household_id: householdId, target_user_id: targetId, actor_user_id: actorId, action: actionName, details });
      return error;
    };

    if (action === "list_admin_data") {
      const [{ data: households, error: housesErr }, { data: accessRows, error: accessListErr }, { data: memberships, error: membersErr }, { data: roleRows, error: rolesErr }] = await Promise.all([
        admin.from("households").select("id,name").order("name"),
        admin.from("user_access").select("user_id,status,valid_from,valid_until"),
        admin.from("household_members").select("user_id,household_id,role,is_active,valid_from,valid_until"),
        admin.from("household_member_roles").select("user_id,household_id,role")
      ]);
      if (housesErr || accessListErr || membersErr || rolesErr) return response({ error: housesErr?.message || accessListErr?.message || membersErr?.message || rolesErr?.message }, 500);
      const rolesByMembership = new Map<string, string[]>();
      for (const rr of roleRows || []) { const key = `${rr.household_id}:${rr.user_id}`; rolesByMembership.set(key, [...(rolesByMembership.get(key) || []), rr.role]); }
      const authUsers: any[] = [];
      for (let page = 1; page <= 10; page++) {
        const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 100 });
        if (error) return response({ error: error.message }, 500);
        authUsers.push(...(data.users || []));
        if (!data.users || data.users.length < 100) break;
      }
      const authById = new Map(authUsers.map(u => [u.id, u]));
      const accessById = new Map((accessRows || []).map(a => [a.user_id, a]));
      const users = (memberships || []).map(m => {
        const au: any = authById.get(m.user_id);
        const ua: any = accessById.get(m.user_id);
        const roles = rolesByMembership.get(`${m.household_id}:${m.user_id}`) || (m.role === "PENDING" ? ["PENDING"] : [m.role]);
        return { ...m, roles, email: au?.email || "", display_name: au?.user_metadata?.display_name || au?.user_metadata?.full_name || "", account_status: ua?.status || "UNKNOWN", account_valid_from: ua?.valid_from || null, account_valid_until: ua?.valid_until || null };
      });
      return response({ households: households || [], users });
    }

    if (action === "create") {
      const email = String(body.email || "").trim().toLowerCase(), password = String(body.password || ""), displayName = String(body.display_name || "").trim();
      const memberships = Array.isArray(body.memberships) ? body.memberships : [];
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8 || !memberships.length || memberships.length > 20) return response({ error: "Enter a valid email, password (8+ characters), and 1–20 household assignments." }, 400);
      const accountFrom = parseDate(body.account_valid_from, "account start date"), accountUntil = parseDate(body.account_valid_until, "account expiry"); validRange(accountFrom, accountUntil, "Account");
      const seen = new Set<string>(), rows: Record<string, unknown>[] = [];
      for (const m of memberships) {
        const hid = String(m.household_id || ""), roles = Array.isArray(m.roles) ? [...new Set(m.roles.map((x: unknown) => String(x)))] : [String(m.role || "")];
        if (!hid || seen.has(hid) || !roles.length || roles.some((r: string) => !allowedRoles.has(r)) || (roles.includes("PENDING") && roles.length > 1)) return response({ error: "Invalid or duplicate household assignment." }, 400);
        const role = roles.includes("ADMIN") ? "ADMIN" : roles.includes("SHOPPING_SHORTAGES") ? "SHOPPING_SHORTAGES" : "PENDING";
        seen.add(hid);
        const from = parseDate(m.valid_from, "membership start date"), until = parseDate(m.valid_until, "membership expiry"); validRange(from, until, "Membership");
        const { data: house, error: houseErr } = await admin.from("households").select("id").eq("id", hid).maybeSingle();
        if (houseErr || !house) return response({ error: "One selected household does not exist." }, 400);
        rows.push({ household_id: hid, role, roles: roles.filter((r: string) => r !== "PENDING"), is_active: true, valid_from: from || new Date().toISOString(), valid_until: until });
      }
      const { data: created, error: createErr } = await admin.auth.admin.createUser({ email, password, email_confirm: true, user_metadata: { display_name: displayName } });
      if (createErr || !created.user) return response({ error: createErr?.message || "Could not create user." }, 400);
      const targetId = created.user.id;
      const rollback = async () => { await admin.auth.admin.deleteUser(targetId); };
      const { error: uaErr } = await admin.from("user_access").insert({ user_id: targetId, status: "ACTIVE", valid_from: accountFrom || new Date().toISOString(), valid_until: accountUntil, created_by: actorId });
      if (uaErr) { await rollback(); return response({ error: uaErr.message }, 400); }
      const memberRows = rows.map(r => ({ household_id: r.household_id, role: r.role, is_active: r.is_active, valid_from: r.valid_from, valid_until: r.valid_until, user_id: targetId }));
      const { error: memErr } = await admin.from("household_members").insert(memberRows);
      if (memErr) { await rollback(); return response({ error: memErr.message }, 400); }
      for (const r of rows) {
        if (Array.isArray(r.roles) && r.roles.length) {
          const roleInserts = r.roles.map((role: string) => ({ household_id: r.household_id, user_id: targetId, role }));
          const { error: roleInsertErr } = await admin.from("household_member_roles").upsert(roleInserts, { onConflict: "household_id,user_id,role", ignoreDuplicates: true });
          if (roleInsertErr) { await admin.from("household_members").delete().eq("user_id", targetId); await rollback(); return response({ error: roleInsertErr.message }, 400); }
        }
        const logErr = await audit(String(r.household_id), targetId, "USER_CREATED", { email, roles: r.roles, role: r.role, account_valid_from: accountFrom, account_valid_until: accountUntil, membership_valid_from: r.valid_from, membership_valid_until: r.valid_until });
        if (logErr) return response({ user_id: targetId, warning: "Account created but an audit entry failed.", audit_error: logErr.message }, 201);
      }
      return response({ user_id: targetId, email, linked_households: memberRows.length }, 201);
    }

    if (action === "update_account") {
      const targetId = String(body.user_id || "");
      if (!targetId || targetId === actorId) return response({ error: "Invalid target account." }, 400);
      const status = String(body.status || "");
      if (!new Set(["ACTIVE", "SUSPENDED"]).has(status)) return response({ error: "Status must be ACTIVE or SUSPENDED." }, 400);
      const from = parseDate(body.valid_from, "account start date"), until = parseDate(body.valid_until, "account expiry"); validRange(from, until, "Account");
      const { data: target, error: targetErr } = await admin.from("user_access").select("user_id,status,valid_from,valid_until").eq("user_id", targetId).maybeSingle();
      if (targetErr || !target) return response({ error: "Target account has no user_access record." }, 404);
      const finalFrom = body.valid_from === undefined ? target.valid_from : from;
      const finalUntil = body.valid_until === undefined ? target.valid_until : until;
      validRange(finalFrom, finalUntil, "Account");
      const { error: updateErr } = await admin.from("user_access").update({ status, valid_from: finalFrom, valid_until: finalUntil, updated_at: new Date().toISOString() }).eq("user_id", targetId);
      if (updateErr) return response({ error: updateErr.message }, 400);
      const { data: memberships } = await admin.from("household_members").select("household_id").eq("user_id", targetId);
      for (const m of memberships || []) { const logErr = await audit(m.household_id, targetId, status === "ACTIVE" ? "ACCOUNT_REACTIVATED" : "ACCOUNT_SUSPENDED", { status, valid_from: from, valid_until: until }); if (logErr) return response({ warning: "Account updated but audit logging failed.", audit_error: logErr.message }, 200); }
      return response({ user_id: targetId, status, valid_from: from, valid_until: until });
    }

    if (action === "update_membership") {
      const targetId = String(body.user_id || ""), householdId = String(body.household_id || ""), roles = Array.isArray(body.roles) ? [...new Set(body.roles.map((x: unknown) => String(x)))] : [String(body.role || "")];
      if (!targetId || targetId === actorId || !householdId || !roles.length || roles.some((r: string) => !allowedRoles.has(r)) || (roles.includes("PENDING") && roles.length > 1)) return response({ error: "Invalid membership update. The primary administrator account cannot be modified here." }, 400);
      const role = roles.includes("ADMIN") ? "ADMIN" : roles.includes("SHOPPING_SHORTAGES") ? "SHOPPING_SHORTAGES" : "PENDING";
      const isActive = body.is_active === undefined ? true : Boolean(body.is_active);
      const from = parseDate(body.valid_from, "membership start date"), until = parseDate(body.valid_until, "membership expiry"); validRange(from, until, "Membership");
      const { data: targetAuth, error: targetAuthErr } = await admin.auth.admin.getUserById(targetId);
      if (targetAuthErr || !targetAuth.user) return response({ error: "Target account not found." }, 404);
      if ((targetAuth.user.email || "").toLowerCase() === PRINCIPAL_ADMIN_EMAIL) return response({ error: "The primary administrator account is protected." }, 403);
      const { data: current, error: currentErr } = await admin.from("household_members").select("user_id,household_id,role,is_active,valid_from,valid_until").eq("user_id", targetId).eq("household_id", householdId).maybeSingle();
      if (currentErr || !current) return response({ error: "Membership not found." }, 404);
      const finalFrom = body.valid_from === undefined ? (current as any).valid_from : from;
      const finalUntil = body.valid_until === undefined ? (current as any).valid_until : until;
      const finalActive = body.is_active === undefined ? (current as any).is_active : isActive;
      validRange(finalFrom, finalUntil, "Membership");
      if (!roles.includes("ADMIN") && current.role === "ADMIN") {
        const { count, error: adminCountErr } = await admin.from("household_member_roles").select("user_id", { count: "exact", head: true }).eq("household_id", householdId).eq("role", "ADMIN");
        if (adminCountErr) return response({ error: adminCountErr.message }, 500);
        if ((count || 0) <= 1) return response({ error: "يجب أن يبقى في البيت مسؤول ADMIN واحد على الأقل." }, 400);
      }
      const { error: updateErr } = await admin.from("household_members").update({ role, is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil }).eq("user_id", targetId).eq("household_id", householdId);
      if (updateErr) return response({ error: updateErr.message }, 400);
      const { error: deleteRolesErr } = await admin.from("household_member_roles").delete().eq("household_id", householdId).eq("user_id", targetId);
      if (deleteRolesErr) return response({ error: deleteRolesErr.message }, 400);
      const roleRows = roles.filter((r: string) => r !== "PENDING").map((r: string) => ({ household_id: householdId, user_id: targetId, role: r }));
      if (roleRows.length) {
        const { error: insertRolesErr } = await admin.from("household_member_roles").insert(roleRows);
        if (insertRolesErr) return response({ error: insertRolesErr.message }, 400);
      }
      const logErr = await audit(householdId, targetId, "MEMBERSHIP_UPDATED", { old_role: current.role, role, roles, is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil });
      if (logErr) return response({ warning: "Membership updated but audit logging failed.", audit_error: logErr.message }, 200);
      return response({ user_id: targetId, household_id: householdId, role, roles, is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil });
    }
    return response({ error: "Unsupported action." }, 400);
  } catch (error) {
    return response({ error: error instanceof Error ? error.message : "Unexpected server error." }, 500);
  }
});
