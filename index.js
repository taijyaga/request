export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (request.method !== "POST") {
      return jsonRes({ ok: false, message: "POSTのみ対応しています" }, 405);
    }

    const url = new URL(request.url);
    let body = {};
    try {
      body = await request.json();
    } catch {
      return jsonRes({ ok: false, message: "JSONの形式が正しくありません" }, 400);
    }

    // 1. 確認コードの生成とメール送信（/send-code）
    if (url.pathname === "/send-code") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!email.includes("@") || password.length < 6) {
        return jsonRes(
          { ok: false, message: "メールアドレスと6文字以上のパスワードを入力してください" },
          400
        );
      }

      const existing = await env.DM_KV.get(`user:${email}`);
      if (existing) {
        return jsonRes({ ok: false, message: "このメールアドレスは既に登録されています" }, 400);
      }

      const code = String(Math.floor(100000 + Math.random() * 900000));
      const passHash = await sha256(password);

      // 10分間（600秒）だけKVに一時保存
      await env.DM_KV.put(
        `verify:${email}`,
        JSON.stringify({ code, passHash }),
        { expirationTtl: 600 }
      );

      const mailRes = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: "お取り寄せDM <onboarding@resend.dev>",
          to: [email],
          subject: "【お取り寄せDM】本人確認コードのお知らせ",
          text: `確認コードは【 ${code} 】です。\n10分以内に画面へ入力してください。`,
        }),
      });

      if (!mailRes.ok) {
        return jsonRes({ ok: false, message: "メール送信に失敗しました" }, 502);
      }

      return jsonRes({ ok: true, message: "確認コードをメールに送信しました（10分間有効）" });
    }

    // 2. 確認コードの照合と本登録（/verify-code）
    if (url.pathname === "/verify-code") {
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();

      const raw = await env.DM_KV.get(`verify:${email}`);
      if (!raw) {
        return jsonRes(
          { ok: false, message: "確認コードの有効期限が切れているか、未送信です" },
          400
        );
      }

      const pending = JSON.parse(raw);
      if (pending.code !== code) {
        return jsonRes({ ok: false, message: "確認コードが一致しません" }, 400);
      }

      const uid = "u_" + crypto.randomUUID().replace(/-/g, "").slice(0, 12);
      await env.DM_KV.put(
        `user:${email}`,
        JSON.stringify({ uid, email, passHash: pending.passHash, createdAt: Date.now() })
      );

      await env.DM_KV.delete(`verify:${email}`);

      return jsonRes({ ok: true, uid, email, message: "本人確認が完了しました！" });
    }

    // 3. 通常ログイン（/login）
    if (url.pathname === "/login") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      const raw = await env.DM_KV.get(`user:${email}`);
      if (!raw) {
        return jsonRes({ ok: false, message: "メールアドレスまたはパスワードが違います" }, 401);
      }

      const user = JSON.parse(raw);
      const passHash = await sha256(password);
      if (user.passHash !== passHash) {
        return jsonRes({ ok: false, message: "メールアドレスまたはパスワードが違います" }, 401);
      }

      return jsonRes({ ok: true, uid: user.uid, email: user.email });
    }

    return jsonRes({ ok: false, message: "Not Found" }, 404);
  },
};

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "https://taijyaga.github.io",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json; charset=utf-8",
  };
}

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: corsHeaders() });
}
