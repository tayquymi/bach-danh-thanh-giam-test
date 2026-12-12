import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const json = (status: number, body: Record<string, unknown>) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  if (req.method !== "POST") return json(405, { error: "Method not allowed" });

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!supabaseUrl || !anonKey || !serviceRoleKey) {
      return json(500, { error: "Thiếu cấu hình bí mật phía máy chủ." });
    }

    const authHeader = req.headers.get("Authorization") || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    if (!token) return json(401, { error: "Bạn chưa đăng nhập." });

    const authClient = createClient(supabaseUrl, anonKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: userData, error: userError } = await authClient.auth.getUser(token);
    if (userError || !userData.user) return json(401, { error: "Phiên đăng nhập không hợp lệ." });

    const actorId = userData.user.id;
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    const { data: actorProfile, error: actorError } = await adminClient
      .from("profiles").select("role").eq("id", actorId).maybeSingle();
    if (actorError) {
      console.error("delete-user actor profile lookup failed:", actorError.message);
      return json(500, {
        error: "Không đọc được quyền Super Admin từ hồ sơ: " + actorError.message,
        diagnostic: "actor_profile_lookup_failed"
      });
    }
    if (actorProfile?.role !== "super_admin") {
      console.warn("delete-user denied: actor role is", actorProfile?.role ?? "missing");
      return json(403, {
        error: "Tài khoản gọi chức năng không có vai trò Super Admin.",
        diagnostic: "actor_role_not_super_admin",
        actual_role: actorProfile?.role ?? null
      });
    }

    const body = await req.json().catch(() => ({}));
    const targetId = String(body.user_id || "").trim();
    if (!targetId) return json(400, { error: "Thiếu mã tài khoản cần xóa." });
    if (targetId === actorId) return json(400, { error: "Không thể tự xóa tài khoản đang đăng nhập." });

    const { data: targetProfile, error: targetError } = await adminClient
      .from("profiles").select("role").eq("id", targetId).maybeSingle();
    if (targetError || !targetProfile) return json(404, { error: "Không tìm thấy hồ sơ tài khoản." });
    if (targetProfile.role === "super_admin") {
      console.warn("delete-user denied: target is super_admin", targetId);
      return json(403, {
        error: "Không thể xóa tài khoản Super Admin.",
        diagnostic: "target_is_super_admin"
      });
    }

    const { data: targetUser, error: targetUserError } = await adminClient.auth.admin.getUserById(targetId);
    if (targetUserError || !targetUser.user) return json(404, { error: "Không tìm thấy tài khoản đăng nhập." });

    const { error: deleteError } = await adminClient.auth.admin.deleteUser(targetId);
    if (deleteError) return json(500, { error: "Không xóa được tài khoản: " + deleteError.message });

    const { error: auditError } = await adminClient.from("audit_logs").insert({
      actor_id: null,
      action: "delete_account",
      target_table: "auth.users",
      target_id: targetId,
      details: {
        deleted_email: targetUser.user.email || null,
        deleted_role: targetProfile.role,
        actor_id: actorId,
        note: "Tài khoản bị Super Admin xóa vĩnh viễn; lịch sử và danh tự đã công bố được giữ lại.",
      },
    });

    if (auditError) {
      return json(200, {
        success: true,
        warning: "Tài khoản đã bị xóa nhưng chưa ghi được nhật ký kiểm toán: " + auditError.message,
      });
    }

    return json(200, { success: true, message: "Đã xóa vĩnh viễn tài khoản." });
  } catch (error) {
    return json(500, { error: error instanceof Error ? error.message : "Lỗi máy chủ không xác định." });
  }
});
