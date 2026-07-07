import { useState, type FormEvent } from 'react';
import { api } from '../api/client';

export default function Login() {
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState<string | null>(null);

    const onSubmit = async (e: FormEvent) => {
        e.preventDefault();
        setError(null);
        try {
            await api.login(email, password);
        } catch {
            setError('Invalid email or password.');
        }
    };

    return (
        <section className="page">
            <h1>Log in</h1>
            <form onSubmit={onSubmit}>
                <label>
                    Email
                    <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
                </label>
                <label>
                    Password
                    <input
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        required
                    />
                </label>
                {error && <p role="alert">{error}</p>}
                <button type="submit">Log in</button>
            </form>
        </section>
    );
}
