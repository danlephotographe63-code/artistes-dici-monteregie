
export async function onRequestPost() {
  return new Response(
    JSON.stringify({ message: "Session fermée." }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie":
          "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/api/admin; Max-Age=0"
      }
    }
  );
}
