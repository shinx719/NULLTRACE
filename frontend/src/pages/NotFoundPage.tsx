import { Link } from "react-router";
import { t } from "../i18n";

export function NotFoundPage() {
  return (
    <div className="space-y-4 py-16 text-center">
      <h1 className="text-2xl font-semibold">{t.notFound.title}</h1>
      <Link to="/" className="btn btn-secondary">
        {t.notFound.back}
      </Link>
    </div>
  );
}
