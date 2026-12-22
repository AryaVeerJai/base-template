import { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

async function api(path, method = 'GET', body) {
  const res = await fetch('/api' + path, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.token || ''}` },
    body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.message || 'Request failed'), { status: res.status });
  return data;
}

const logout = () => { delete localStorage.token; location.reload(); };

function Auth({ onLogin }) {
  const [register, setRegister] = useState(false);
  const [message, setMessage] = useState('');
  async function submit(e) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    try {
      const r = await api(register ? '/register' : '/login', 'POST', body);
      if (register) { setMessage(r.message); setRegister(false); }
      else { localStorage.token = r.token; onLogin(); }
    } catch (err) { setMessage(err.message); }
  }
  return (
    <form className="card" onSubmit={submit}>
      <h2>{register ? 'Register' : 'Log in'}</h2>
      {register && <label>Name<input name="name" required /></label>}
      <label>Email<input name="email" type="email" required /></label>
      <label>Password<input name="password" type="password" minLength={8} required /></label>
      {message && <p>{message}</p>}
      <div className="actions">
        <button>{register ? 'Register' : 'Log in'}</button>
        <button type="button" onClick={() => setRegister(!register)}>{register ? 'I have an account' : 'Create account'}</button>
      </div>
    </form>
  );
}

function Users() {
  const [data, setData] = useState();
  const [error, setError] = useState('');
  const load = useCallback(() => api('/users').then(setData).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const act = async (path, method) => {
    try { await api(path, method); setError(''); } catch (e) { setError(e.message); }
    load();
  };
  if (!data) return <p>{error || 'Loading…'}</p>;
  return (
    <section className="card">
      <h2>Users ({data.used} of {data.maxUsers} approved)</h2>
      {error && <p className="error">{error}</p>}
      {data.users.map((u) => (
        <div className="row" key={u._id}>
          <span>{u.name} · {u.email} · {u.status}</span>
          <div className="actions">
            {u.status === 'pending' && <button onClick={() => act(`/users/${u._id}/approve`, 'POST')}>Approve</button>}
            {u.role !== 'admin' && <button onClick={() => act(`/users/${u._id}`, 'DELETE')}>Remove</button>}
          </div>
        </div>
      ))}
    </section>
  );
}

function App() {
  const [settings, setSettings] = useState({});
  const [me, setMe] = useState();
  const loadMe = useCallback(() => {
    if (localStorage.token) api('/me').then(setMe).catch((e) => { if (e.status === 401) delete localStorage.token; });
  }, []);

  useEffect(() => {
    api('/settings').then((s) => { setSettings(s); document.title = s.name || 'App'; });
    loadMe();
  }, [loadMe]);

  return (
    <main className={me ? '' : 'narrow'}>
      <header style={{ borderBottom: `4px solid ${settings.themeColor || '#2563eb'}` }}>
        {settings.logoUrl && <img src={settings.logoUrl} alt="" height="40" />}
        <h1>{settings.name}</h1>
        {me && <button onClick={logout}>Log out</button>}
      </header>
      {!me && <Auth onLogin={loadMe} />}
      {me && <p>Welcome, {me.name}</p>}
      {me?.role === 'admin' && <Users />}
    </main>
  );
}

createRoot(document.getElementById('root')).render(<App />);
