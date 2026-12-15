package platform

import (
	"context"
	"errors"
	"os/exec"
	"testing"
)

func fakeRun(signed map[string]bool) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		img := args[len(args)-1]
		if signed[img] {
			return []byte("ok"), nil
		}
		// A real non-zero exit, so it is an *exec.ExitError.
		_, err := exec.Command("sh", "-c", "exit 1").Output()
		return nil, err
	}
}

func TestUnsignedImageIsCapped(t *testing.T) {
	ev, err := Verify(context.Background(), Options{Images: []string{"a:1", "b:1"}, Key: "k.pub", Run: fakeRun(map[string]bool{"a:1": true})})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Findings) != 1 || ev.Findings[0].Location != "b:1" || ev.Findings[0].Cap != 69 {
		t.Fatalf("%+v", ev.Findings)
	}
}

func TestKeylessArgs(t *testing.T) {
	var got []string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) { got = args; return nil, nil }
	if _, err := Verify(context.Background(), Options{Images: []string{"a:1"}, Identity: "ci@.*", Issuer: "https://token.actions.githubusercontent.com", Run: run}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 || got[1] != "--certificate-identity-regexp" {
		t.Fatalf("%v", got)
	}
}

func TestVerificationThatCannotRunIsError(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("executable file not found")
	}
	if _, err := Verify(context.Background(), Options{Images: []string{"a:1"}, Key: "k", Run: run}); err == nil {
		t.Fatal("missing cosign must not read as a pass")
	}
	if _, err := Verify(context.Background(), Options{Images: []string{"a:1"}}); err == nil {
		t.Fatal("missing trust root must error")
	}
}
