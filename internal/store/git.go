package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// GitRepo is a customer's repository.
type GitRepo struct {
	ID         int64
	CustomerID int64
	Name       string
	Branch     string
	Target     string
	Remote     string // plain here; sealed in the database (it can carry a token)
	HookToken  string // secret of the deploy webhook
	DeployedAt *time.Time
	DeployOK   bool
	CreatedAt  time.Time
}

const gitCols = `id, customer_id, name, branch, target, remote, hook_token, deployed_at, deploy_ok, created_at`

// gitRemotePurpose binds a sealed remote address to its column.
const gitRemotePurpose = "git_repos.remote"

func (s *Store) scanGit(row pgx.Row) (*GitRepo, error) {
	g := &GitRepo{}
	err := row.Scan(&g.ID, &g.CustomerID, &g.Name, &g.Branch, &g.Target, &g.Remote, &g.HookToken, &g.DeployedAt, &g.DeployOK, &g.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	g.Remote, err = s.openGitRemote(g.Remote)
	return g, err
}

// openGitRemote opens a sealed remote address. A plain one (written before
// 0.16, or brought back by an older panel backup) is read as it is until
// SealGitRemotes seals it.
func (s *Store) openGitRemote(v string) (string, error) {
	if !strings.HasPrefix(v, "v1:") {
		return v, nil
	}
	if s.box == nil {
		return "", errors.New("no secret key")
	}
	return s.box.open(gitRemotePurpose, v)
}

func (s *Store) sealGitRemote(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if s.box == nil {
		return "", errors.New("no secret key")
	}
	return s.box.seal(gitRemotePurpose, v), nil
}

// SealGitRemotes seals the remote addresses still stored in plain text
// (D15: the only secret that was not sealed). It runs at every start; a
// row changed in between is left for the next start.
func (s *Store) SealGitRemotes(ctx context.Context) (int, error) {
	if s.box == nil {
		return 0, errors.New("no secret key")
	}
	rows, err := s.db.Query(ctx, `SELECT id, remote FROM git_repos WHERE remote <> '' AND remote NOT LIKE 'v1:%'`)
	if err != nil {
		return 0, err
	}
	type plain struct {
		id     int64
		remote string
	}
	var list []plain
	for rows.Next() {
		var p plain
		if err := rows.Scan(&p.id, &p.remote); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, p := range list {
		tag, err := s.db.Exec(ctx, `UPDATE git_repos SET remote=$2 WHERE id=$1 AND remote=$3`, p.id, s.box.seal(gitRemotePurpose, p.remote), p.remote)
		if err != nil {
			return n, err
		}
		n += int(tag.RowsAffected())
	}
	return n, nil
}

// GitRepos lists a customer's repositories.
func (s *Store) GitRepos(ctx context.Context, customerID int64) ([]*GitRepo, error) {
	rows, err := s.db.Query(ctx, `SELECT `+gitCols+` FROM git_repos WHERE customer_id=$1 ORDER BY name`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*GitRepo
	for rows.Next() {
		g, err := s.scanGit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GitRepoByID loads a repository.
func (s *Store) GitRepoByID(ctx context.Context, id int64) (*GitRepo, error) {
	return s.scanGit(s.db.QueryRow(ctx, `SELECT `+gitCols+` FROM git_repos WHERE id=$1`, id))
}

// GitRepoByToken finds the repository of a webhook.
func (s *Store) GitRepoByToken(ctx context.Context, token string) (*GitRepo, error) {
	return s.scanGit(s.db.QueryRow(ctx, `SELECT `+gitCols+` FROM git_repos WHERE hook_token=$1`, token))
}

// SaveGitRepo creates or updates a repository.
func (s *Store) SaveGitRepo(ctx context.Context, g *GitRepo) error {
	remote, err := s.sealGitRemote(g.Remote)
	if err != nil {
		return err
	}
	if g.ID == 0 {
		err := s.db.QueryRow(ctx, `INSERT INTO git_repos(customer_id, name, branch, target, remote, hook_token) VALUES($1,$2,$3,$4,$5,$6) RETURNING id, created_at`,
			g.CustomerID, g.Name, g.Branch, g.Target, remote, g.HookToken).Scan(&g.ID, &g.CreatedAt)
		if isUnique(err) {
			return errors.New("a repository with this name exists already")
		}
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE git_repos SET branch=$2, target=$3, remote=$4 WHERE id=$1`, g.ID, g.Branch, g.Target, remote)
	return err
}

// MarkGitDeployed stores the result of a deployment.
func (s *Store) MarkGitDeployed(ctx context.Context, id int64, ok bool) error {
	_, err := s.db.Exec(ctx, `UPDATE git_repos SET deployed_at=now(), deploy_ok=$2 WHERE id=$1`, id, ok)
	return err
}

// DeleteGitRepo removes a repository.
func (s *Store) DeleteGitRepo(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM git_repos WHERE id=$1`, id)
	return err
}
