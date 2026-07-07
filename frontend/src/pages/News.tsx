import { useState } from 'react';
import { api, type Article } from '../api/client';

// Placeholder feed page — wired to the existing /fetch_news endpoint.
// Once the backend clusters articles into stories, this becomes a
// list of Story cards (one per event, sources listed underneath)
// instead of one card per raw article.
export default function News() {
    const [articles, setArticles] = useState<Article[]>([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const load = async () => {
        setLoading(true);
        setError(null);
        try {
            setArticles(await api.fetchNews('us', ['technology']));
        } catch {
            setError('Could not load news right now.');
        } finally {
            setLoading(false);
        }
    };

    return (
        <section className="page">
            <h1>News</h1>
            <button onClick={load} disabled={loading}>
                {loading ? 'Loading…' : 'Fetch news'}
            </button>
            {error && <p role="alert">{error}</p>}
            <ul className="article-list">
                {articles.map((a) => (
                    <li key={a.link}>
                        <a href={a.link} target="_blank" rel="noopener noreferrer">
                            {a.title}
                        </a>
                        {a.sentiment && <span className="sentiment"> — {a.sentiment}</span>}
                    </li>
                ))}
            </ul>
        </section>
    );
}
