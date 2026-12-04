import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const PRINCIPAL_ADMIN_EMAIL = "medhat.yassen@gmail.com";
const ALLOWED_ROLES = new Set(["ADMIN", "HOUSEHOLD_ADMIN", "SHOPPING_SHORTAGES", "KITCHEN", "TASKS", "PENDING"]);
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { ...corsHeaders, "Content-Type": "application/json" },
});

function parseDate(value: unknown, field: string): string | null {
  if (value === null || value === undefined || value === "") return null;
  const ms = Date.parse(String(value));
  if (!Number.isFinite(ms)) throw new Error(`Invalid ${field}.`);
  return new Date(ms).toISOString();
}
function validRange(from: string | null, until: string | null, label: string) {
  if (from && until && Date.parse(until) <= Date.parse(from)) {
    throw new Error(`${label} expiry must be after its start date.`);
  }
}
function normalizeRoles(value: unknown, legacyRole?: unknown): string[] {
  const input = Array.isArray(value) ? value : [String(legacyRole || "")];
  const roles = [...new Set(input.map((x) => String(x).trim()).filter(Boolean))];
  if (!roles.length || roles.some((r) => !ALLOWED_ROLES.has(r))) {
    throw new Error("اختر صلاحية صحيحة واحدة على الأقل.");
  }
  if (roles.includes("PENDING") && roles.length > 1) {
    throw new Error("PENDING لا يمكن جمعه مع صلاحيات أخرى.");
  }
  if (roles.includes("HOUSEHOLD_ADMIN") && roles.length > 1) {
    throw new Error("HOUSEHOLD_ADMIN صلاحية كاملة للمنزل ولا تُجمع مع صلاحيات أخرى.");
  }
  return roles;
}
// household_members.role remains as a compatibility field for older app code.
// KITCHEN-only users use PENDING in that legacy field; their real permission is in household_member_roles.
function legacyRoleFor(roles: string[]): string {
  if (roles.includes("ADMIN")) return "ADMIN";
  if (roles.includes("HOUSEHOLD_ADMIN")) return "HOUSEHOLD_ADMIN";
  if (roles.includes("SHOPPING_SHORTAGES")) return "SHOPPING_SHORTAGES";
  return "PENDING";
}

Deno.serve(async (req) => {
  let stage = "request_start";
  const send = (body: unknown, status = 200) => {
    if (status >= 500) console.error("[admin-manage-user] server_response", JSON.stringify({ stage, status, body }));
    return response(body, status);
  };
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return send({ error: "Method not allowed" }, 405);

  try {
    stage = "read_environment";
    const url = Deno.env.get("SUPABASE_URL");
    const anon = Deno.env.get("SUPABASE_ANON_KEY");
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anon || !service) {
      return send({ error: "Server configuration missing.", missing: [!url ? "SUPABASE_URL" : null, !anon ? "SUPABASE_ANON_KEY" : null, !service ? "SUPABASE_SERVICE_ROLE_KEY" : null].filter(Boolean) }, 500);
    }

    stage = "read_authorization_header";
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) return send({ error: "Unauthorized" }, 401);
    const caller = createClient(url, anon, {
      global: { headers: { Authorization: authHeader } },
      auth: { autoRefreshToken: false, persistSession: false },
    });

    stage = "validate_caller_token";
    const { data: authData, error: authError } = await caller.auth.getUser();
    if (authError || !authData.user || (authData.user.email || "").toLowerCase() !== PRINCIPAL_ADMIN_EMAIL) {
      return send({ error: "Only the primary Beitna administrator can manage accounts." }, 403);
    }

    // A service-role Auth Admin call validates that the configured credential is accepted
    // by this same Supabase project. Never log or return the secret itself.
    stage = "verify_service_role_credential";
    const admin = createClient(url, service, { auth: { autoRefreshToken: false, persistSession: false } });
    const { error: serviceCheckError } = await admin.auth.admin.listUsers({ page: 1, perPage: 1 });
    if (serviceCheckError) {
      console.error("[admin-manage-user] service_credential_check_failed", JSON.stringify({ message: serviceCheckError.message }));
      return send({ error: "تعذر التحقق من مفتاح الخدمة الخاص بالدالة. راجع SUPABASE_SERVICE_ROLE_KEY في إعدادات Secrets للمشروع نفسه.", diagnostic_stage: stage, detail: serviceCheckError.message }, 500);
    }

    const actorId = authData.user.id;
    stage = "read_primary_admin_access";
    const { data: actorAccess, error: accessErr } = await admin.from("user_access")
      .select("status,valid_from,valid_until").eq("user_id", actorId).maybeSingle();
    if (accessErr) return send({ error: accessErr.message, table: "user_access" }, 500);
    const now = Date.now();
    if (!actorAccess || actorAccess.status !== "ACTIVE" ||
      (actorAccess.valid_from && Date.parse(actorAccess.valid_from) > now) ||
      (actorAccess.valid_until && Date.parse(actorAccess.valid_until) <= now)) {
      return send({ error: "Primary administrator account is not active or has no access record." }, 403);
    }

    stage = "parse_request_body";
    const body = await req.json();
    const action = String(body.action || "");
    const audit = async (householdId: string | null, targetId: string, actionName: string, details: Record<string, unknown>) => {
      const { error } = await admin.from("account_activity_logs").insert({
        household_id: householdId, target_user_id: targetId, actor_user_id: actorId, action: actionName, details,
      });
      return error;
    };

    if (action === "list_admin_data") {
      stage = "list_admin_data_read_tables";
      const [housesResult, accessResult, membersResult, rolesResult] = await Promise.all([
        admin.from("households").select("id,name,created_at").order("created_at").order("name"),
        admin.from("user_access").select("user_id,status,valid_from,valid_until"),
        admin.from("household_members").select("user_id,household_id,role,is_active,valid_from,valid_until"),
        admin.from("household_member_roles").select("user_id,household_id,role"),
      ]);
      const failed = [
        ["households", housesResult.error], ["user_access", accessResult.error],
        ["household_members", membersResult.error], ["household_member_roles", rolesResult.error],
      ].find((entry) => entry[1]);
      if (failed) return send({ error: (failed[1] as any).message, table: failed[0] }, 500);

      stage = "list_admin_data_list_auth_users";
      const authUsers: any[] = [];
      for (let page = 1; page <= 10; page++) {
        const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 100 });
        if (error) return send({ error: error.message, table: "auth.users" }, 500);
        authUsers.push(...(data.users || []));
        if (!data.users || data.users.length < 100) break;
      }
      const authById = new Map(authUsers.map((u) => [u.id, u]));
      const accessById = new Map((accessResult.data || []).map((a: any) => [a.user_id, a]));
      const rolesByMembership = new Map<string, string[]>();
      for (const r of rolesResult.data || []) {
        const key = `${r.household_id}:${r.user_id}`;
        rolesByMembership.set(key, [...(rolesByMembership.get(key) || []), r.role]);
      }
      let householdRows: any[] = [];
      try {
        householdRows = await Promise.all((housesResult.data || []).map(async (h: any) => {
          const { data: stats, error: statsError } = await admin.rpc("admin_household_stats", {
            p_household_id: h.id,
          });
          if (statsError || !stats) {
            throw new Error(statsError
              ? `تعذر حساب بيانات المنزل: ${statsError.message} [${statsError.code || "UNKNOWN"}]`
              : "تعذر استرجاع إحصائيات المنزل.");
          }
          const memberRows = (membersResult.data || []).filter((m: any) => m.household_id === h.id);
          const onlyPrimaryAdmin = memberRows.length === 0 ||
            (memberRows.length === 1 &&
             memberRows[0].user_id === actorId &&
             memberRows[0].role === "ADMIN" &&
             memberRows[0].is_active === true);
          const is_empty = onlyPrimaryAdmin &&
            Object.entries(stats as Record<string, number>)
              .filter(([key]) => key !== "members")
              .every(([, value]) => Number(value) === 0);
          return { ...h, stats, is_empty };
        }));
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        console.error("[admin-manage-user] household_stats_failed", JSON.stringify({ detail }));
        return send({ error: detail, table: "household_stats" }, 500);
      }

      const users = (membersResult.data || []).map((m: any) => {
        const au: any = authById.get(m.user_id);
        const ua: any = accessById.get(m.user_id);
        const roles = rolesByMembership.get(`${m.household_id}:${m.user_id}`) ||
          (m.role && m.role !== "PENDING" ? [m.role] : ["PENDING"]);
        return {
          ...m, roles,
          email: au?.email || "",
          display_name: au?.user_metadata?.display_name || au?.user_metadata?.full_name || "",
          account_status: ua?.status || "UNKNOWN",
          account_valid_from: ua?.valid_from || null,
          account_valid_until: ua?.valid_until || null,
        };
      });
      return send({ households: householdRows, users });
    }

    if (action === "manage_household") {
      stage = "manage_household_validate";
      const householdName = String(body.household_name || body.name || "").trim();
      const targetHouseholdId = body.target_household_id ? String(body.target_household_id) : null;
      const sourceHouseholdId = body.source_household_id ? String(body.source_household_id) : null;
      const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

      if (!householdName || householdName.length > 80) {
        return send({ error: "اكتب اسمًا للمنزل لا يتجاوز 80 حرفًا." }, 400);
      }
      if ((targetHouseholdId && !uuidPattern.test(targetHouseholdId)) ||
          (sourceHouseholdId && !uuidPattern.test(sourceHouseholdId))) {
        return send({ error: "معرّف المنزل غير صحيح." }, 400);
      }
      if (targetHouseholdId && sourceHouseholdId && targetHouseholdId === sourceHouseholdId) {
        return send({ error: "لا يمكن نسخ المنزل إلى نفسه." }, 400);
      }

      stage = "manage_household_atomic_setup";
      const { data: setupResult, error: setupError } = await admin.rpc("admin_setup_household", {
        p_actor_user_id: actorId,
        p_household_name: householdName,
        p_target_household_id: targetHouseholdId,
        p_source_household_id: sourceHouseholdId,
      });
      if (setupError) {
        console.error("[admin-manage-user] household_setup_failed", JSON.stringify({ message: setupError.message }));
        return send({ error: setupError.message }, 400);
      }

      return send({ ...setupResult, created_by: actorId }, 201);
    }

    if (action === "remove_membership") {
      stage = "remove_membership_validate";
      const targetId = String(body.user_id || "");
      const householdId = String(body.household_id || "");
      const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      if (!targetId || !uuidPattern.test(targetId) || !householdId || !uuidPattern.test(householdId)) {
        return send({ error: "اختر مستخدمًا ومنزلًا صحيحين." }, 400);
      }
      if (targetId === actorId) return send({ error: "لا يمكنك إزالة عضوية حساب الأدمن الرئيسي من هذه الشاشة." }, 403);

      stage = "remove_membership_validate_target";
      const { data: targetAuth, error: targetAuthErr } = await admin.auth.admin.getUserById(targetId);
      if (targetAuthErr || !targetAuth.user) return send({ error: targetAuthErr?.message || "Target account not found." }, 404);
      if ((targetAuth.user.email || "").toLowerCase() === PRINCIPAL_ADMIN_EMAIL) {
        return send({ error: "حساب الأدمن الرئيسي محمي ولا يمكن إزالة عضويته." }, 403);
      }

      stage = "remove_membership_read_current";
      const { data: current, error: currentErr } = await admin.from("household_members")
        .select("user_id,household_id,role").eq("user_id", targetId).eq("household_id", householdId).maybeSingle();
      if (currentErr || !current) return send({ error: currentErr?.message || "Membership not found." }, 404);

      stage = "remove_membership_read_roles";
      const { data: currentRoleRows, error: roleReadError } = await admin.from("household_member_roles")
        .select("role").eq("household_id", householdId).eq("user_id", targetId);
      if (roleReadError) return send({ error: roleReadError.message, table: "household_member_roles" }, 500);
      const currentRoles = [...new Set([
        ...(currentRoleRows || []).map((r: any) => String(r.role)),
        ...(current.role && current.role !== "PENDING" ? [String(current.role)] : []),
      ])];
      const isHomeManager = currentRoles.some((r) => ["ADMIN", "HOUSEHOLD_ADMIN"].includes(r));
      if (isHomeManager) {
        // Count managers from the base membership rows as well as the
        // role table, so a legacy role row cannot bypass the last-admin guard.
        const { count, error: countError } = await admin.from("household_members")
          .select("user_id", { count: "exact", head: true })
          .eq("household_id", householdId).in("role", ["ADMIN", "HOUSEHOLD_ADMIN"]);
        if (countError) return send({ error: countError.message, table: "household_members" }, 500);
        if ((count || 0) <= 1) return send({ error: "لا يمكن إزالة آخر مدير للمنزل. عيّن مديرًا آخر أولاً." }, 400);
      }

      // Delete the membership row once. Its foreign key to household_member_roles
      // is ON DELETE CASCADE, so membership and all its role rows disappear as
      // a single database statement rather than two partially independent calls.
      stage = "remove_membership_delete_base";
      const { data: deletedRows, error: deleteMembershipError } = await admin.from("household_members")
        .delete().eq("household_id", householdId).eq("user_id", targetId).select("user_id");
      if (deleteMembershipError) {
        return send({ error: deleteMembershipError.message, table: "household_members", diagnostic_stage: stage }, 500);
      }
      if (!deletedRows?.length) return send({ error: "تعذر إزالة العضوية: لم يتم العثور على ربط نشط لهذا المنزل." }, 404);

      const logError = await audit(householdId, targetId, "MEMBERSHIP_REMOVED", {
        old_role: current.role, old_roles: currentRoles, household_id: householdId,
      });
      if (logError) return send({ user_id: targetId, household_id: householdId, warning: "تم إزالة ربط المنزل لكن تعذر تسجيل حدث التدقيق.", audit_error: logError.message }, 200);
      return send({ user_id: targetId, household_id: householdId, removed: true });
    }

    if (action === "add_membership") {
      stage = "add_membership_validate";
      const targetId = String(body.user_id || "");
      const householdId = String(body.household_id || "");
      let roles: string[];
      try { roles = normalizeRoles(body.roles, body.role); }
      catch (e) { return send({ error: e instanceof Error ? e.message : "Invalid roles." }, 400); }

      const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      if (!targetId || !uuidPattern.test(targetId) || !householdId || !uuidPattern.test(householdId)) {
        return send({ error: "اختر مستخدمًا ومنزلًا صحيحين." }, 400);
      }
      if (targetId === actorId || roles.includes("ADMIN")) {
        return send({ error: "لا يمكن استخدام هذه العملية لمنح ADMIN أو ربط حساب الأدمن الرئيسي." }, 403);
      }

      stage = "add_membership_validate_target";
      const [{ data: targetAuth, error: authTargetError }, { data: targetAccess, error: accessTargetError }, { data: house, error: houseError }] = await Promise.all([
        admin.auth.admin.getUserById(targetId),
        admin.from("user_access").select("user_id,status,valid_from,valid_until").eq("user_id", targetId).maybeSingle(),
        admin.from("households").select("id,name").eq("id", householdId).maybeSingle(),
      ]);
      if (authTargetError || !targetAuth?.user) return send({ error: authTargetError?.message || "الحساب غير موجود." }, 404);
      if ((targetAuth.user.email || "").toLowerCase() === PRINCIPAL_ADMIN_EMAIL) {
        return send({ error: "حساب الأدمن الرئيسي لا يُدار من شاشة العضويات." }, 403);
      }
      if (accessTargetError || !targetAccess || targetAccess.status !== "ACTIVE") {
        return send({ error: accessTargetError?.message || "الحساب غير نشط أو لا يملك سجل وصول." }, 400);
      }
      if (houseError || !house) return send({ error: houseError?.message || "المنزل غير موجود." }, 404);

      const accountNow = Date.now();
      if ((targetAccess.valid_from && Date.parse(targetAccess.valid_from) > accountNow) ||
          (targetAccess.valid_until && Date.parse(targetAccess.valid_until) <= accountNow)) {
        return send({ error: "صلاحية الحساب غير سارية حاليًا." }, 400);
      }

      stage = "add_membership_check_existing";
      const { data: existing, error: existingError } = await admin.from("household_members")
        .select("user_id").eq("user_id", targetId).eq("household_id", householdId).maybeSingle();
      if (existingError) return send({ error: existingError.message }, 500);
      if (existing) return send({ error: "هذا المستخدم مرتبط بهذا المنزل بالفعل. عدّل صلاحية العضوية الموجودة بدل إضافة ربط مكرر." }, 409);

      const from = parseDate(body.valid_from, "membership start date") || new Date().toISOString();
      const until = parseDate(body.valid_until, "membership expiry");
      validRange(from, until, "Membership");
      const legacyRole = legacyRoleFor(roles);
      const isActive = !roles.includes("PENDING");

      stage = "add_membership_insert";
      const { error: membershipInsertError } = await admin.from("household_members").insert({
        household_id: householdId,
        user_id: targetId,
        role: legacyRole,
        is_active: isActive,
        valid_from: from,
        valid_until: until,
      });
      if (membershipInsertError) return send({ error: membershipInsertError.message, table: "household_members" }, 400);

      stage = "add_membership_assign_roles";
      const roleRows = roles.filter((role) => role !== "PENDING")
        .map((role) => ({ household_id: householdId, user_id: targetId, role }));
      if (roleRows.length) {
        const { error: roleError } = await admin.from("household_member_roles")
          .upsert(roleRows, { onConflict: "household_id,user_id,role", ignoreDuplicates: true });
        if (roleError) {
          await admin.from("household_member_roles").delete().eq("household_id", householdId).eq("user_id", targetId);
          await admin.from("household_members").delete().eq("household_id", householdId).eq("user_id", targetId);
          return send({ error: roleError.message, table: "household_member_roles" }, 400);
        }
      }

      stage = "add_membership_audit";
      const logError = await audit(householdId, targetId, "MEMBERSHIP_ADDED", {
        household_name: house.name,
        roles,
        legacy_role: legacyRole,
        is_active: isActive,
        valid_from: from,
        valid_until: until,
      });
      if (logError) {
        return send({ user_id: targetId, household_id: householdId, roles, warning: "تم ربط المستخدم لكن تعذر تسجيل حدث التدقيق.", audit_error: logError.message }, 201);
      }
      return send({ user_id: targetId, household_id: householdId, household_name: house.name, roles, role: legacyRole, is_active: isActive }, 201);
    }

    if (action === "create") {
      stage = "create_validate_input";
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      const displayName = String(body.display_name || "").trim();
      const memberships = Array.isArray(body.memberships) ? body.memberships : [];
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8 || !memberships.length || memberships.length > 20) {
        return send({ error: "Enter a valid email, password (8+ characters), and 1–20 household assignments." }, 400);
      }
      const accountFrom = parseDate(body.account_valid_from, "account start date");
      const accountUntil = parseDate(body.account_valid_until, "account expiry");
      validRange(accountFrom, accountUntil, "Account");
      const seen = new Set<string>();
      const rows: any[] = [];
      for (const m of memberships) {
        const hid = String(m.household_id || "");
        let roles: string[];
        try { roles = normalizeRoles(m.roles, m.role); }
        catch (e) { return send({ error: e instanceof Error ? e.message : "Invalid roles." }, 400); }
        if (roles.includes("ADMIN")) return send({ error: "صلاحية ADMIN محجوزة لحساب الأدمن الرئيسي فقط." }, 400);
        if (!hid || seen.has(hid)) return send({ error: "Invalid or duplicate household assignment." }, 400);
        seen.add(hid);
        const from = parseDate(m.valid_from, "membership start date");
        const until = parseDate(m.valid_until, "membership expiry");
        validRange(from, until, "Membership");
        const { data: house, error: houseErr } = await admin.from("households").select("id").eq("id", hid).maybeSingle();
        if (houseErr || !house) return send({ error: houseErr?.message || "One selected household does not exist.", table: "households" }, 400);
        rows.push({ household_id: hid, roles, role: legacyRoleFor(roles), is_active: !roles.includes("PENDING"), valid_from: from || new Date().toISOString(), valid_until: until });
      }

      stage = "create_auth_user";
      const { data: created, error: createErr } = await admin.auth.admin.createUser({
        email, password, email_confirm: true, user_metadata: { display_name: displayName },
      });
      if (createErr || !created.user) return send({ error: createErr?.message || "Could not create user." }, 400);
      const targetId = created.user.id;
      const rollback = async () => { await admin.auth.admin.deleteUser(targetId); };
      stage = "create_user_access";
      const { error: uaErr } = await admin.from("user_access").insert({
        user_id: targetId, status: "ACTIVE", valid_from: accountFrom || new Date().toISOString(), valid_until: accountUntil, created_by: actorId,
      });
      if (uaErr) { await rollback(); return send({ error: uaErr.message, table: "user_access" }, 400); }
      stage = "create_household_memberships";
      const memberRows = rows.map((r) => ({ household_id: r.household_id, role: r.role, is_active: r.is_active, valid_from: r.valid_from, valid_until: r.valid_until, user_id: targetId }));
      const { error: memErr } = await admin.from("household_members").insert(memberRows);
      if (memErr) { await rollback(); return send({ error: memErr.message, table: "household_members" }, 400); }

      stage = "create_household_member_roles";
      for (const r of rows) {
        const roleRows = r.roles.filter((role: string) => role !== "PENDING")
          .map((role: string) => ({ household_id: r.household_id, user_id: targetId, role }));
        if (roleRows.length) {
          const { error: roleErr } = await admin.from("household_member_roles")
            .upsert(roleRows, { onConflict: "household_id,user_id,role", ignoreDuplicates: true });
          if (roleErr) {
            await admin.from("household_members").delete().eq("user_id", targetId);
            await rollback();
            return send({ error: roleErr.message, table: "household_member_roles" }, 400);
          }
        }
      }
      for (const r of rows) {
        const logErr = await audit(r.household_id, targetId, "USER_CREATED", {
          email, roles: r.roles, legacy_role: r.role,
          account_valid_from: accountFrom, account_valid_until: accountUntil,
          membership_valid_from: r.valid_from, membership_valid_until: r.valid_until,
        });
        if (logErr) return send({ user_id: targetId, warning: "Account created but an audit entry failed.", audit_error: logErr.message }, 201);
      }
      return send({ user_id: targetId, email, linked_households: memberRows.length }, 201);
    }

    if (action === "update_account") {
      stage = "update_account";
      const targetId = String(body.user_id || "");
      if (!targetId || targetId === actorId) return send({ error: "Invalid target account." }, 400);
      const status = String(body.status || "");
      if (!new Set(["ACTIVE", "SUSPENDED"]).has(status)) return send({ error: "Status must be ACTIVE or SUSPENDED." }, 400);
      const from = parseDate(body.valid_from, "account start date");
      const until = parseDate(body.valid_until, "account expiry");
      validRange(from, until, "Account");
      const { data: target, error: targetErr } = await admin.from("user_access")
        .select("user_id,status,valid_from,valid_until").eq("user_id", targetId).maybeSingle();
      if (targetErr || !target) return send({ error: targetErr?.message || "Target account has no user_access record." }, 404);
      const finalFrom = body.valid_from === undefined ? target.valid_from : from;
      const finalUntil = body.valid_until === undefined ? target.valid_until : until;
      validRange(finalFrom, finalUntil, "Account");
      const { error: updateErr } = await admin.from("user_access").update({
        status, valid_from: finalFrom, valid_until: finalUntil, updated_at: new Date().toISOString(),
      }).eq("user_id", targetId);
      if (updateErr) return send({ error: updateErr.message, table: "user_access" }, 400);
      const { data: memberships, error: membershipsErr } = await admin.from("household_members")
        .select("household_id").eq("user_id", targetId);
      if (membershipsErr) return send({ error: membershipsErr.message, table: "household_members" }, 500);
      for (const m of memberships || []) {
        const logErr = await audit(m.household_id, targetId, status === "ACTIVE" ? "ACCOUNT_REACTIVATED" : "ACCOUNT_SUSPENDED", {
          status, valid_from: finalFrom, valid_until: finalUntil,
        });
        if (logErr) return send({ warning: "Account updated but audit logging failed.", audit_error: logErr.message }, 200);
      }
      return send({ user_id: targetId, status, valid_from: finalFrom, valid_until: finalUntil });
    }

    if (action === "update_membership") {
      stage = "update_membership_validate";
      const targetId = String(body.user_id || "");
      const householdId = String(body.household_id || "");
      let roles: string[];
      try { roles = normalizeRoles(body.roles, body.role); }
      catch (e) { return send({ error: e instanceof Error ? e.message : "Invalid roles." }, 400); }
      if (roles.includes("ADMIN")) return send({ error: "صلاحية ADMIN محجوزة لحساب الأدمن الرئيسي فقط." }, 400);
      if (!targetId || targetId === actorId || !householdId) {
        return send({ error: "Invalid membership update. The primary administrator account cannot be modified here." }, 400);
      }
      const isActive = body.is_active === undefined ? true : Boolean(body.is_active);
      const from = parseDate(body.valid_from, "membership start date");
      const until = parseDate(body.valid_until, "membership expiry");
      validRange(from, until, "Membership");
      stage = "update_membership_validate_target";
      const { data: targetAuth, error: targetAuthErr } = await admin.auth.admin.getUserById(targetId);
      if (targetAuthErr || !targetAuth.user) return send({ error: targetAuthErr?.message || "Target account not found." }, 404);
      if ((targetAuth.user.email || "").toLowerCase() === PRINCIPAL_ADMIN_EMAIL) {
        return send({ error: "The primary administrator account is protected." }, 403);
      }
      stage = "update_membership_read_current";
      const { data: current, error: currentErr } = await admin.from("household_members")
        .select("user_id,household_id,role,is_active,valid_from,valid_until")
        .eq("user_id", targetId).eq("household_id", householdId).maybeSingle();
      if (currentErr || !current) return send({ error: currentErr?.message || "Membership not found.", table: "household_members" }, 404);
      const finalFrom = body.valid_from === undefined ? current.valid_from : from;
      const finalUntil = body.valid_until === undefined ? current.valid_until : until;
      const finalActive = roles.includes("PENDING") ? false :
        (body.is_active === undefined ? current.is_active : isActive);
      validRange(finalFrom, finalUntil, "Membership");

      stage = "update_membership_read_current_roles";
      const { data: currentRolesRows, error: currentRolesErr } = await admin.from("household_member_roles")
        .select("role").eq("household_id", householdId).eq("user_id", targetId);
      if (currentRolesErr) return send({ error: currentRolesErr.message, table: "household_member_roles" }, 500);
      const currentRoles = (currentRolesRows || []).map((r: any) => r.role as string);
      const currentHasManager = currentRoles.some((r) => ["ADMIN", "HOUSEHOLD_ADMIN"].includes(r));
      const desiredHasManager = roles.some((r) => ["ADMIN", "HOUSEHOLD_ADMIN"].includes(r));
      if (currentHasManager && !desiredHasManager) {
        const { count, error: managerCountErr } = await admin.from("household_member_roles")
          .select("user_id", { count: "exact", head: true })
          .eq("household_id", householdId).in("role", ["ADMIN", "HOUSEHOLD_ADMIN"]);
        if (managerCountErr) return send({ error: managerCountErr.message, table: "household_member_roles" }, 500);
        if ((count || 0) <= 1) return send({ error: "يجب أن يبقى مدير واحد على الأقل لهذا المنزل." }, 400);
      }

      // Add selected roles first, then update the legacy membership row, then remove unselected roles.
      // This avoids losing existing permissions if the role insert fails.
      stage = "update_membership_upsert_roles";
      const desiredRows = roles.filter((r) => r !== "PENDING")
        .map((role) => ({ household_id: householdId, user_id: targetId, role }));
      if (desiredRows.length) {
        const { error: upsertErr } = await admin.from("household_member_roles")
          .upsert(desiredRows, { onConflict: "household_id,user_id,role", ignoreDuplicates: true });
        if (upsertErr) return send({ error: upsertErr.message, table: "household_member_roles" }, 400);
      }
      stage = "update_membership_update_base_row";
      const { error: updateErr } = await admin.from("household_members").update({
        role: legacyRoleFor(roles), is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil,
      }).eq("user_id", targetId).eq("household_id", householdId);
      if (updateErr) return send({ error: updateErr.message, table: "household_members" }, 400);
      stage = "update_membership_remove_unselected_roles";
      for (const oldRole of currentRoles) {
        if (!roles.includes(oldRole)) {
          const { error: deleteErr } = await admin.from("household_member_roles").delete()
            .eq("household_id", householdId).eq("user_id", targetId).eq("role", oldRole);
          if (deleteErr) return send({ error: deleteErr.message, table: "household_member_roles", warning: "Membership row updated; role cleanup did not finish." }, 500);
        }
      }
      const logErr = await audit(householdId, targetId, "MEMBERSHIP_UPDATED", {
        old_role: current.role, old_roles: currentRoles, role: legacyRoleFor(roles), roles,
        is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil,
      });
      if (logErr) return send({ warning: "Membership updated but audit logging failed.", audit_error: logErr.message }, 200);
      return send({ user_id: targetId, household_id: householdId, role: legacyRoleFor(roles), roles, is_active: finalActive, valid_from: finalFrom, valid_until: finalUntil });
    }

    return send({ error: "Unsupported action." }, 400);
  } catch (error) {
    console.error("[admin-manage-user] unhandled_exception", JSON.stringify({
      stage,
      name: error instanceof Error ? error.name : "UnknownError",
      message: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
    }));
    return send({ error: error instanceof Error ? error.message : "Unexpected server error.", diagnostic_stage: stage }, 500);
  }
});
