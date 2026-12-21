
const corsHeaders = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store"
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, ...extra }
  });
}

function b64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}

function decode64(s) {
  const binary = atob(s.replace(/-/g,"+").replace(/_/g,"/"));
  return Uint8Array.from(binary,c=>c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    {name:"HMAC",hash:"SHA-256"},false,["sign"]
  );
  return b64url(new Uint8Array(
    await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(value))
  ));
}

async function authenticated(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/leonist_session=([^;]+)/);
  if (!match || !env.ADMIN_SESSION_SECRET) return false;

  try {
    const [payload, signature] = match[1].split(".");
    if (!payload || !signature) return false;
    const expected = await sign(payload,env.ADMIN_SESSION_SECRET);
    if (signature !== expected) return false;

    const data = JSON.parse(new TextDecoder().decode(decode64(payload)));
    return data.exp > Date.now();
  } catch {
    return false;
  }
}

function cookie(value, maxAge) {
  return `leonist_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=${maxAge}`;
}

async function db(env, table, method="GET", body=null, query="") {
  const response = await fetch(
    `${env.SUPABASE_URL}/rest/v1/${table}${query}`,
    {
      method,
      headers:{
        "apikey":env.SUPABASE_SERVICE_ROLE_KEY,
        "Authorization":`Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        "Content-Type":"application/json",
        "Prefer":"resolution=merge-duplicates,return=minimal"
      },
      body:body ? JSON.stringify(body) : undefined
    }
  );

  if (!response.ok) {
  const detail = await response.text();
  throw new Error("Database HTTP " + response.status + ": " + detail);
}
  return response;
}

async function upload(env, data, folder) {
  if (!data) return null;

  const match = data.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) throw new Error("Unsupported image format");

  const mime = match[1];
  const bytes = decode64(match[2]);

  if (bytes.length > 5 * 1024 * 1024)
    throw new Error("Image must be smaller than 5 MB");

  const extension = mime === "image/jpeg" ? "jpg" : mime.split("/")[1];
  const path = `${folder}/${crypto.randomUUID()}.${extension}`;

  const response = await fetch(
    `${env.SUPABASE_URL}/storage/v1/object/leonist-media/${path}`,
    {
      method:"POST",
      headers:{
        "apikey":env.SUPABASE_SERVICE_ROLE_KEY,
        "Authorization":`Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        "Content-Type":mime,
        "x-upsert":"true"
      },
      body:bytes
    }
  );

  if (!response.ok) throw new Error("Image upload failed");

  return `${env.SUPABASE_URL}/storage/v1/object/public/leonist-media/${path}`;
}

async function getContent(env) {
  const [contentResponse, photosResponse] = await Promise.all([
    db(env,"leonist_content","GET",null,"?id=eq.1&select=*"),
    db(env,"leonist_photos","GET",null,"?select=*&order=id.asc")
  ]);

  const content = await contentResponse.json();
  const photos = await photosResponse.json();

  return {
    logo_url:content[0]?.logo_url || "",
    photos
  };
}

async function handle(request, env) {
  const url = new URL(request.url);
  const route = url.pathname;

  if (!env.SUPABASE_URL ||
      !env.SUPABASE_SERVICE_ROLE_KEY ||
      !env.ADMIN_SESSION_SECRET ||
      !env.ADMIN_USERNAME ||
      !env.ADMIN_PASSWORD) {
    return json({error:"Server configuration incomplete"},500);
  }

  if (route === "/api/login" && request.method === "POST") {
    const body = await request.json();

    if (body.username !== env.ADMIN_USERNAME ||
        body.password !== env.ADMIN_PASSWORD) {
      return json({error:"Incorrect username or password"},401);
    }

    const payload = b64url(new TextEncoder().encode(JSON.stringify({
      exp:Date.now()+8*60*60*1000
    })));

    const signature = await sign(payload,env.ADMIN_SESSION_SECRET);

    return json({success:true},200,{
      "Set-Cookie":cookie(`${payload}.${signature}`,28800)
    });
  }

  if (route === "/api/logout" && request.method === "POST") {
    return json({success:true},200,{"Set-Cookie":cookie("",0)});
  }

  if (route === "/api/content" && request.method === "GET") {
    return json(await getContent(env));
  }

  if (!(await authenticated(request,env)))
    return json({error:"Please log in"},401);

  if (route === "/api/save" && request.method === "POST") {
    const body = await request.json();

    if (!Array.isArray(body.photos) || body.photos.length !== 10)
      return json({error:"Exactly 10 photo entries are required"},400);

    let logoUrl = body.logo_data
      ? await upload(env,body.logo_data,"logos")
      : null;

    const photos = [];

    for (const p of body.photos) {
      const old = await db(
        env,"leonist_photos","GET",null,
        `?id=eq.${Number(p.id)}&select=image_url`
      );
      const oldRows = await old.json();

      const imageUrl = p.image_data
        ? await upload(env,p.image_data,"photos")
        : oldRows[0]?.image_url || null;

      photos.push({
        id:Number(p.id),
        title:String(p.title || "").slice(0,200),
        whatsapp_number:String(p.whatsapp_number || "").slice(0,30),
        image_url:imageUrl,
        updated_at:new Date().toISOString()
      });
    }

    await db(env,"leonist_photos","POST",photos,"?on_conflict=id");

    if (logoUrl) {
      await db(env,"leonist_content","PATCH",
        {logo_url:logoUrl,updated_at:new Date().toISOString()},
        "?id=eq.1"
      );
    }

    return json({success:true});
  }

  return json({error:"Not found"},404);
}

export async function onRequest(context) {
  try {
    return await handle(context.request,context.env);
  } catch (error) {
    return json({error:error.message || "Server error"},500);
  }
}
