package fbhttp

import (
	"crypto/sha256"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/users"
)

// attemptLimit allows burst failed attempts at once, and one more each interval.
type attemptLimit struct {
	burst    float64
	interval time.Duration
}

var (
	// The address of a client on a public network identifies it well enough to
	// be strict, without locking out the owner of the account.
	clientAccountLimit = attemptLimit{burst: 10, interval: 30 * time.Second}
	clientLimit        = attemptLimit{burst: 50, interval: 5 * time.Second}

	// This one is for attackers with many addresses. It also is the only one if
	// the address is an internal one, which can be that of a proxy that does not
	// tell the address of the client, and hence the same for everyone.
	accountLimit = attemptLimit{burst: 100, interval: 10 * time.Second}
)

// maxAttemptBuckets limits the memory that can be used up by making up names.
const maxAttemptBuckets = 100_000

// passwordAttempts limits how often passwords can be guessed.
var passwordAttempts = &attemptLimiter{}

type attemptKey [sha256.Size]byte

type attemptBucket struct {
	limit    attemptLimit
	attempts float64 // that are left as of updated
	updated  time.Time
}

func (b *attemptBucket) refill(now time.Time) {
	b.attempts = min(b.limit.burst, b.attempts+float64(now.Sub(b.updated))/float64(b.limit.interval))
	b.updated = now
}

type attemptLimiter struct {
	mu      sync.Mutex
	buckets map[attemptKey]*attemptBucket
}

// take uses up an attempt of client to guess the password of account. It has to
// be called before the password is checked, or parallel requests would all get
// through, and succeeded once it turned out to be right. If there are no attempts
// left, wait is the time until the next one.
func (l *attemptLimiter) take(now time.Time, account, client string) (succeeded func(), wait time.Duration) {
	limits := map[attemptKey]attemptLimit{
		newAttemptKey("account", account): accountLimit,
	}
	if addr, err := netip.ParseAddr(client); err == nil && !isInternal(addr) {
		if addr.Is6() {
			// Whoever has one address usually has the whole subnet.
			prefix, _ := addr.Prefix(64)
			client = prefix.String()
		}
		limits[newAttemptKey("client", client)] = clientLimit
		limits[newAttemptKey("client account", client, account)] = clientAccountLimit
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	for key, limit := range limits {
		b := l.buckets[key]
		if b == nil {
			b = l.add(now, key, limit)
		}
		b.refill(now)
		if b.attempts < 1 {
			wait = max(wait, time.Duration((1-b.attempts)*float64(limit.interval)))
		}
	}
	if wait > 0 {
		return nil, wait
	}

	l.change(limits, -1)
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.change(limits, 1)
	}, 0
}

func (l *attemptLimiter) change(limits map[attemptKey]attemptLimit, by float64) {
	for key := range limits {
		if b := l.buckets[key]; b != nil {
			b.attempts += by
		}
	}
}

func (l *attemptLimiter) add(now time.Time, key attemptKey, limit attemptLimit) *attemptBucket {
	if len(l.buckets) >= maxAttemptBuckets {
		for k, b := range l.buckets {
			if b.refill(now); b.attempts >= b.limit.burst {
				delete(l.buckets, k)
			}
		}
		// Make room for a good number, as going through all of them takes time.
		for k := range l.buckets {
			if len(l.buckets) <= maxAttemptBuckets*3/4 {
				break
			}
			delete(l.buckets, k)
		}
	}

	if l.buckets == nil {
		l.buckets = make(map[attemptKey]*attemptBucket)
	}
	b := &attemptBucket{limit: limit, attempts: limit.burst, updated: now}
	l.buckets[key] = b
	return b
}

func newAttemptKey(kind string, parts ...string) attemptKey {
	return attemptKey(deriveKey(nil, kind, parts...))
}

// tooManyAttempts responds to a request for which there are no attempts left.
func tooManyAttempts(w http.ResponseWriter, wait time.Duration) int {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	return http.StatusTooManyRequests
}

// checkOwnPassword checks the password that a user has to repeat in order to
// change something important. The status is not 0 if it is wrong.
func checkOwnPassword(w http.ResponseWriter, r *http.Request, d *data, password string) (int, error) {
	succeeded, wait := passwordAttempts.take(time.Now(), "user "+d.user.Username, clientIP(r))
	if wait > 0 {
		return tooManyAttempts(w, wait), nil
	}

	if !users.CheckPwd(password, d.user.Password) {
		return http.StatusBadRequest, fberrors.ErrCurrentPasswordIncorrect
	}
	succeeded()
	return 0, nil
}
