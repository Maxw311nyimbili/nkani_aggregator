import { useState, type FormEvent } from 'react';
import { api } from '../api/client';

export default function Signup() {
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState<string | null>(null);

    const onSubmit = async (e: FormEvent) => {
        e.preventDefault();
        setError(null);
        try {
            await api.signup(email, password);
        } catch {
            setError('Could not create that account.');
        }
    };

    return (
        <section className="page">
            <h1>Sign up</h1>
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
                <button type="submit">Create account</button>
            </form>
        </section>
    );
}
