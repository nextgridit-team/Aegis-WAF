package app

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var riskUpdateScript = redis.NewScript(`
local t=redis.call('TIME')
local now=tonumber(t[1])*1000+tonumber(t[2])/1000
local half=tonumber(ARGV[1])
local ttl=tonumber(ARGV[2])
local ip=ARGV[3]
local w={tonumber(ARGV[4]),tonumber(ARGV[5]),tonumber(ARGV[6]),tonumber(ARGV[7]),tonumber(ARGV[8]),tonumber(ARGV[9])}
local th={tonumber(ARGV[10]),tonumber(ARGV[11]),tonumber(ARGV[12]),tonumber(ARGV[13])}
local site=ARGV[14]
local registry=KEYS[3]
local dead=redis.call('ZRANGE',registry,0,127)
for _,member in ipairs(dead) do
 if redis.call('EXISTS',member)==0 then redis.call('ZREM',registry,member) end
end
local card=redis.call('ZCARD',registry)
local overflow=0
local scores={}
for i=0,1 do
 local kind=ARGV[15+i*7]
 if kind~='' then
  local key=KEYS[1+i]
  local existed=redis.call('ZSCORE',registry,key)
  if not existed and card>=100000 then
   overflow=1
   scores[#scores+1]=false
  else
   local prev=redis.call('HMGET',key,'score','at','half','c1','c2','c3','c4','c5','c6','p1','p2','p3','p4','p5','p6')
   local score=0
   if prev[1] and prev[2] then
    local phalf=half
    if prev[3] and tonumber(prev[3])>0 then phalf=tonumber(prev[3]) end
    local elapsed=(now-tonumber(prev[2]))/1000
    if elapsed<0 then elapsed=0 end
    score=tonumber(prev[1])*0.5^(elapsed/phalf)
   end
   local fields={'score',tostring(score),'at',now,'half',half,'kind',kind,'ip',ip,'site',site,'t1',th[1],'t2',th[2],'t3',th[3],'t4',th[4]}
   for j=1,6 do
    local c=tonumber(ARGV[16+i*7+(j-1)]) or 0
    if c>0 then
     score=score+c*w[j]
     fields[#fields+1]='c'..j
     fields[#fields+1]=tostring((tonumber(prev[3+j]) or 0)+c)
     fields[#fields+1]='p'..j
     fields[#fields+1]=tostring((tonumber(prev[9+j]) or 0)+c*w[j])
    end
   end
   if not existed then fields[#fields+1]='first' fields[#fields+1]=now end
   redis.call('HSET',key,unpack(fields))
   redis.call('PEXPIRE',key,ttl)
   redis.call('ZADD',registry,score,key)
   scores[#scores+1]=tostring(score)
  end
 end
end
redis.call('PEXPIRE',registry,864000000)
return {overflow,unpack(scores)}
`)

// riskUpdate applies one operation as a single EVALSHA, sharing the work
// channel, timeout and failure cooldown discipline with Take. The risk
// update runs after the response completes, so this round trip is off the
// response path; under pressure it fails fast and the request is signalled.
func (s *sharedRateState) riskUpdate(ctx context.Context, op riskOperation) (riskUpdateResult, error) {
	if len(op.writes) < 1 || len(op.writes) > 2 {
		return riskUpdateResult{}, errors.New("invalid risk operation")
	}
	if time.Now().UnixMilli() < s.retryAfter.Load() {
		return riskUpdateResult{}, errors.New("shared risk state unavailable")
	}
	select {
	case s.work <- struct{}{}:
		defer func() { <-s.work }()
	default:
		return riskUpdateResult{}, errors.New("shared risk state busy")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.stored.Settings.TimeoutMS)*time.Millisecond)
	defer cancel()
	client, release := s.acquire()
	defer release()
	prefix := "aegis:{" + s.stored.Namespace + "}:risk:"
	keys := []string{prefix + op.writes[0].key, prefix + op.writes[len(op.writes)-1].key, prefix + "registry"}
	values, e := riskUpdateScript.Run(ctx, client, keys, riskScriptArgs(op)...).Slice()
	if e != nil || len(values) != 1+len(op.writes) {
		s.failures.Add(1)
		s.retryAfter.Store(time.Now().Add(250 * time.Millisecond).UnixMilli())
		return riskUpdateResult{}, errors.New("shared risk state unavailable")
	}
	return parseRiskReply(values, len(op.writes))
}

// riskScriptArgs flattens one operation into the EVALSHA argument vector: the
// half-life, TTL and identity, six weights, four thresholds, the site, then
// the two write slots (kind plus six counts each, blank when unused).
func riskScriptArgs(op riskOperation) []any {
	args := make([]any, 0, 29)
	args = append(args, int(op.halfLife.Seconds()), int(riskRecordTTL(op.halfLife).Milliseconds()), op.ip)
	for _, weight := range op.weights {
		args = append(args, weight)
	}
	for _, threshold := range op.thresholds {
		args = append(args, threshold)
	}
	args = append(args, strconv.FormatInt(op.site, 10))
	for i := 0; i < 2; i++ {
		if i < len(op.writes) {
			args = append(args, op.writes[i].kind, op.writes[i].counts[0], op.writes[i].counts[1], op.writes[i].counts[2], op.writes[i].counts[3], op.writes[i].counts[4], op.writes[i].counts[5])
			continue
		}
		args = append(args, "", 0, 0, 0, 0, 0, 0)
	}
	return args
}

// parseRiskReply decodes the script's reply: the overflow flag first, then one
// score string per write slot.
func parseRiskReply(values []any, writes int) (riskUpdateResult, error) {
	out := riskUpdateResult{scores: make([]float64, writes), scored: make([]bool, writes)}
	if n, ok := values[0].(int64); ok {
		out.overflow = n == 1
	}
	for i, value := range values[1:] {
		text, ok := value.(string)
		if !ok {
			continue
		}
		score, e := strconv.ParseFloat(text, 64)
		if e != nil {
			return riskUpdateResult{}, errors.New("malformed risk reply")
		}
		out.scores[i] = score
		out.scored[i] = true
	}
	return out, nil
}

// riskList pages a site's records from the shared registry: the page after a
// cursor starts strictly below its score, in windows bounded by riskListScanCap
// members per call. Ordering follows the score at last contribution; the
// evidence object shows the score decayed at read time.
func (s *sharedRateState) riskList(ctx context.Context, q riskListQuery) (riskListResult, error) {
	client, release := s.acquire()
	defer release()
	prefix := "aegis:{" + s.stored.Namespace + "}:risk:"
	registry := prefix + "registry"
	maximum := "+inf"
	if q.hasCursor {
		maximum = "(" + strconv.FormatFloat(q.cursorScore, 'g', -1, 64)
	}
	page := make([]riskRecordView, 0, q.limit+1)
	scanned := 0
	for offset := 0; scanned < riskListScanCap; offset += riskListWindow {
		members, e := client.ZRangeArgs(ctx, redis.ZRangeArgs{Key: registry, Start: "-inf", Stop: maximum, ByScore: true, Rev: true, Offset: int64(offset), Count: riskListWindow}).Result()
		if e != nil {
			return riskListResult{}, e
		}
		if len(members) == 0 {
			break
		}
		scanned += len(members)
		for _, view := range s.riskViews(ctx, client, members) {
			if view.site != q.site {
				continue
			}
			if len(page) == q.limit+1 {
				break
			}
			page = append(page, view)
		}
		if len(page) >= q.limit+1 {
			break
		}
	}
	var out riskListResult
	if len(page) > q.limit {
		page = page[:q.limit]
		out.next = encodeRiskCursor(page[len(page)-1].score)
	}
	out.views = page
	return out, nil
}

// riskViews loads record hashes for registry members in one pipeline; members
// whose record already expired are skipped.
func (s *sharedRateState) riskViews(ctx context.Context, client *redis.Client, members []string) []riskRecordView {
	pipe := client.Pipeline()
	hashes := make([]*redis.MapStringStringCmd, len(members))
	ttls := make([]*redis.DurationCmd, len(members))
	for i, member := range members {
		hashes[i] = pipe.HGetAll(ctx, member)
		ttls[i] = pipe.TTL(ctx, member)
	}
	if _, e := pipe.Exec(ctx); e != nil {
		return nil
	}
	now := time.Now()
	views := make([]riskRecordView, 0, len(members))
	for i, member := range members {
		fields := hashes[i].Val()
		if len(fields) == 0 {
			continue
		}
		views = append(views, riskViewFromHash(member, fields, now, ttls[i].Val()))
	}
	return views
}

// riskViewFromHash decodes one record hash into the backend-neutral view.
func riskViewFromHash(key string, fields map[string]string, now time.Time, ttl time.Duration) riskRecordView {
	view := riskRecordView{key: key, site: parseInt64(fields["site"]), kind: fields["kind"], ip: fields["ip"], halfLifeS: parseInt(fields["half"]), first: parseTime(fields["first"]), at: parseTime(fields["at"])}
	view.score = riskDecay(parseFloat(fields["score"]), view.at, now, time.Duration(view.halfLifeS)*time.Second)
	view.thresholds = [4]int{parseInt(fields["t1"]), parseInt(fields["t2"]), parseInt(fields["t3"]), parseInt(fields["t4"])}
	for i := 0; i < riskSignalCount; i++ {
		view.counts[i] = parseInt(fields["c"+strconv.Itoa(i+1)])
		view.points[i] = parseInt(fields["p"+strconv.Itoa(i+1)])
	}
	if ttl > 0 {
		view.expires = now.Add(ttl)
	}
	return view
}

func parseInt(text string) int {
	value, e := strconv.Atoi(text)
	if e != nil {
		return 0
	}
	return value
}

func parseInt64(text string) int64 {
	value, e := strconv.ParseInt(text, 10, 64)
	if e != nil {
		return 0
	}
	return value
}

func parseFloat(text string) float64 {
	value, e := strconv.ParseFloat(text, 64)
	if e != nil {
		return 0
	}
	return value
}

func parseTime(text string) time.Time {
	ms, e := strconv.ParseInt(text, 10, 64)
	if e != nil {
		return time.Time{}
	}
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// riskForgiveScript reads one record hash and deletes it with its registry
// membership in a single atomic EVALSHA, so a contribution racing the forgive
// either lands before the read (and is forgiven with it) or after the delete
// (and re-accumulates from zero). The reply is the remaining PTTL in
// milliseconds followed by the hash's field/value pairs; an empty reply means
// the record was already gone.
var riskForgiveScript = redis.NewScript(`
local fields=redis.call('HGETALL',KEYS[1])
if #fields==0 then return {} end
local ttl=redis.call('PTTL',KEYS[1])
redis.call('DEL',KEYS[1])
redis.call('ZREM',KEYS[2],KEYS[1])
local out={ttl}
for i=1,#fields do out[#out+1]=fields[i] end
return out
`)

// riskForgive zeroes one record in the shared backend, returning the prior
// view for the audit trail. The caller owns the response and audit; a shared
// failure surfaces as the listing's 503.
func (s *sharedRateState) riskForgive(ctx context.Context, key string) (riskRecordView, bool, error) {
	client, release := s.acquire()
	defer release()
	prefix := "aegis{" + s.stored.Namespace + "}:risk:"
	values, e := riskForgiveScript.Run(ctx, client, []string{prefix + key, prefix + "registry"}).Slice()
	if e != nil {
		return riskRecordView{}, false, e
	}
	if len(values) == 0 {
		return riskRecordView{}, false, nil
	}
	fields := make(map[string]string, len(values)/2)
	for i := 1; i+1 < len(values); i += 2 {
		if name, ok := values[i].(string); ok {
			if value, ok := values[i+1].(string); ok {
				fields[name] = value
			}
		}
	}
	if len(fields) == 0 {
		return riskRecordView{}, false, nil
	}
	ttl := time.Duration(0)
	if ms, ok := values[0].(int64); ok && ms > 0 {
		ttl = time.Duration(ms) * time.Millisecond
	}
	return riskViewFromHash(key, fields, time.Now(), ttl), true, nil
}

// riskRecord loads one record by key from the shared backend.
func (s *sharedRateState) riskRecord(ctx context.Context, key string) (riskRecordView, bool, error) {
	client, release := s.acquire()
	defer release()
	full := "aegis:{" + s.stored.Namespace + "}:risk:" + key
	pipe := client.Pipeline()
	hash := pipe.HGetAll(ctx, full)
	ttl := pipe.TTL(ctx, full)
	if _, e := pipe.Exec(ctx); e != nil {
		return riskRecordView{}, false, e
	}
	fields := hash.Val()
	if len(fields) == 0 {
		return riskRecordView{}, false, nil
	}
	return riskViewFromHash(key, fields, time.Now(), ttl.Val()), true, nil
}
