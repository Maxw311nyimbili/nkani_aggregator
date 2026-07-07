// Thin fetch wrapper around the current Flask backend's JSON endpoints
// (see ../../../flask_app.py). Base URL comes from an env var so the
// backend can move to FastAPI later without touching call sites.

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:5000';

class ApiError extends Error {
    status: number;

    constructor(status: number, message: string) {
        super(message);
        this.status = status;
    }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${BASE_URL}${path}`, {
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        ...init,
    });
    if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new ApiError(res.status, body || res.statusText);
    }
    return res.json() as Promise<T>;
}

export interface Article {
    title: string;
    link: string;
    published: string;
    image: string | null;
    description: string;
    sentiment?: 'Positive' | 'Negative' | 'Neutral';
}

export const api = {
    fetchNews: (country: string, categories: string[]) =>
        request<Article[]>('/fetch_news', {
            method: 'POST',
            body: JSON.stringify({ country, categories }),
        }),
    login: (email: string, password: string) =>
        request<{ user_id: string }>('/login', {
            method: 'POST',
            body: JSON.stringify({ email, password }),
        }),
    signup: (email: string, password: string) =>
        request<{ user_id: string }>('/signup', {
            method: 'POST',
            body: JSON.stringify({ email, password }),
        }),
    logout: () => request<void>('/logout'),
    getComments: (articleLink: string) =>
        request<Array<{ id: number; text: string; user_id: string }>>('/get_comments', {
            method: 'POST',
            body: JSON.stringify({ article_link: articleLink }),
        }),
};

export { ApiError };
