package signin

import (
	"context"
	"errors"
	"strings"

	"github.com/junkerderprovinz/parleyport/kit/sealedkey"
)

// NewCodes returns fresh recovery codes from Config.Codes in place of all the
// owner had, for an app that hands them out on a page of its own. The app
// checks who asks. An error of Config.Codes comes back as it is. Calling it
// inside Mint blocks forever, because both take the same lock.
func (a *Auth) NewCodes(ctx context.Context) ([]string, error) {
	if a.cfg.Codes == nil {
		return nil, errors.New("signin: Config.Codes keeps no recovery codes")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	codes, err := a.cfg.Codes.NewCodes()
	if err != nil {
		return nil, err
	}
	acc, err := a.owner(ctx)
	if errors.Is(err, ErrNotFound) {
		return codes, nil
	}
	if err != nil {
		return nil, err
	}
	acc.Recovery, acc.LegacyRecovery = nil, nil
	return codes, a.cfg.Store.Apply(ctx, a.doc(kindAccount, acc.ID, acc))
}

// appCodes reports whether the recovery codes of acc are the app's.
func (a *Auth) appCodes(acc *account) bool { return a.cfg.Codes != nil && acc.Owner }

// useAppCode uses code up as one of the app's and reports whether it counted.
func (a *Auth) useAppCode(ctx context.Context, code string) (bool, error) {
	// What cannot be a code takes no Argon2 slot.
	if sealedkey.NormalCode(code) == "" {
		return false, nil
	}
	release, err := a.hashing(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	err = a.cfg.Codes.UseCode(code)
	if errors.Is(err, sealedkey.ErrWrong) {
		return false, nil
	}
	return err == nil, err
}

// resetsWithAppCode reports whether code is one of the app's and lets the
// account called name have a new password, and uses it up. The codes are the
// owner's, so they reset nobody else.
func (a *Auth) resetsWithAppCode(ctx context.Context, name, code string) (bool, error) {
	if a.cfg.Codes == nil || a.Anyone() || sealedkey.NormalCode(code) == "" {
		return false, nil
	}
	acc, err := a.owner(ctx)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if name = strings.TrimSpace(name); !a.cfg.Owner && name != "" && !strings.EqualFold(name, acc.Name) {
		return false, a.burn(ctx)
	}
	return a.useAppCode(ctx, code)
}
