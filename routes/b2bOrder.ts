/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        const forbiddenPatterns = [
          /constructor/i,
          /prototype/i,
          /__proto__/i,
          /\bthis\b/i,
          /\bprocess\b/i,
          /\brequire\b/i,
          /\bexec/i,
          /\bspawn/i,
          /\bglobal/i,
          /\bFunction\b/i,
          /\beval\b/i,
          /import/i,
          /mainModule/i,
          /child_process/i,
          /getPrototypeOf/i,
          /setPrototypeOf/i,
          /getOwnProperty/i,
          /\\u/i,
          /\\x/i,
          /\+/,
          /`/,
          /\bReflect\b/i,
          /\bProxy\b/i,
          /\bString\b/i,
          /\bBuffer\b/i,
          /\batob\b/i,
          /\bbtoa\b/i,
          /\bRegExp\b/i,
          /\bObject\b/i,
          /\bArray\b/i,
          /\bjoin\b/i,
          /\bconcat\b/i,
          /\breverse\b/i,
          /\breduce\b/i,
          /\bmap\b/i,
          /\bfilter\b/i,
          /\bslice\b/i,
          /\bsplice\b/i,
          /\bfromCharCode\b/i,
          /\bfromCodePoint\b/i,
          /\bunescape\b/i,
          /\bdecode\b/i
        ]

        if (forbiddenPatterns.some(pattern => pattern.test(orderLinesData))) {
          throw new Error('Blocked dangerous input!')
        }

        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
