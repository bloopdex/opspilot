import { Link } from "react-router";
import { Card, Empty, PageHeader } from "../components/ui";

export function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" />
      <Card>
        <Empty title="There is no page at this address">
          <Link to="/" className="link">
            Go to the overview
          </Link>
        </Empty>
      </Card>
    </>
  );
}
