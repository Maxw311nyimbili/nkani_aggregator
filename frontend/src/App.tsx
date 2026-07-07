import { Link, Route, Routes } from 'react-router-dom';
import Home from './pages/Home';
import News from './pages/News';
import Login from './pages/Login';
import Signup from './pages/Signup';
import Admin from './pages/Admin';
import './App.css';

export default function App() {
    return (
        <>
            <nav className="site-nav">
                <Link to="/">Nkani</Link>
                <Link to="/news">News</Link>
                <Link to="/login">Log in</Link>
                <Link to="/signup">Sign up</Link>
                <Link to="/admin">Admin</Link>
            </nav>
            <main>
                <Routes>
                    <Route path="/" element={<Home />} />
                    <Route path="/news" element={<News />} />
                    <Route path="/login" element={<Login />} />
                    <Route path="/signup" element={<Signup />} />
                    <Route path="/admin" element={<Admin />} />
                </Routes>
            </main>
        </>
    );
}
