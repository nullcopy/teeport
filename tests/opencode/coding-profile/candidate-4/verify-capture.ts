import { caseContract, ensure, httpContract, load, trafficContract } from "./contract"
import { plan } from "../candidate-3/config"

// Recheck retained original bytes/states with the pre-capture contract. No SDK.
try {
  const requests = load("./fixtures/requests.json")
  const cases = load("./fixtures/cases.json")
  for (const request of requests) {
    const body = httpContract(request)
    ensure(JSON.stringify(body) === JSON.stringify(request.body))
  }
  trafficContract(requests, plan)
  for (const item of plan.cases) caseContract(item, cases[item.id])
  console.log('{"status":"pass","mode":"retained_capture_contract","posts":10,"completed_tool_rounds":6}')
} catch {
  console.log('{"status":"retained_capture_contract_failed"}')
  process.exitCode = 1
}
