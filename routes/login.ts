/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * FICHIER CORRIGE - Audit OWASP Juice Shop
 * Correctifs appliques :
 *   - Finding 1 (SQL Injection - Authentication Bypass) : requete parametree
 *   - Finding 6 (Exposition du hash password dans le JWT) : payload JWT assaini
 */
import { type Request, type Response, type NextFunction } from 'express'
import config from 'config'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges, users } from '../data/datacache'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as models from '../models/index'
import { type User } from '../data/types'
import * as utils from '../lib/utils'

export function login () {
  function afterLogin (user: User, res: Response, next: NextFunction) {
    BasketModel.findOrCreate({ where: { UserId: user.id } })
      .then(([basket]: [BasketModel, boolean]) => {
        // --- CORRECTIF Finding 6 : on exclut les champs sensibles du JWT ---
        const { password, totpSecret, ...safeUserData } = user as any
        const authenticatedUser = { data: safeUserData, bid: basket.id }
        // --- FIN CORRECTIF ---
        const token = security.authorize(authenticatedUser)
        security.authenticatedUsers.put(token, authenticatedUser)
        res.json({ authentication: { token, bid: basket.id, umail: user.email } })
      }).catch((error: Error) => {
        next(error)
      })
  }

  return (req: Request, res: Response, next: NextFunction) => {
    // --- CORRECTIF Finding 1 : requete parametree (plus de concatenation) ---
    models.sequelize.query(
      'SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL',
      { bind: [req.body.email, security.hash(req.body.password)], model: UserModel, plain: true }
    )
      // --- FIN CORRECTIF ---
      .then((authenticatedUser) => {
        // --- CORRECTIF Finding 6 (suite) : conversion en objet simple ---
        // authenticatedUser est une instance Sequelize brute (dataValues,
        // _previousDataValues, etc. en interne) : on la convertit d'abord
        // en objet JavaScript simple avant toute manipulation, sinon les
        // champs sensibles restent presents dans les copies internes
        // meme apres un destructuring de surface.
        const plainUser = (authenticatedUser != null && typeof (authenticatedUser as any).get === 'function')
          ? (authenticatedUser as any).get({ plain: true })
          : authenticatedUser
        const user = utils.queryResultToJson(plainUser)
        // --- FIN CORRECTIF ---
        if (user.data?.id && user.data.totpSecret !== '') {
          res.status(401).json({
            status: 'totp_token_required',
            data: {
              tmpToken: security.authorize({
                userId: user.data.id,
                type: 'password_valid_needs_second_factor_token'
              })
            }
          })
        } else if (user.data?.id) {
          afterLogin(user.data, res, next)
        } else {
          res.status(401).send(res.__('Invalid email or password.'))
        }
      }).catch((error: Error) => {
        next(error)
      })
  }

  function verifyPostLoginChallenges (user: User) {
    challengeUtils.solveIf(challenges.loginAdminChallenge, () => { return user.id === users.admin.id })
    challengeUtils.solveIf(challenges.loginJimChallenge, () => { return user.id === users.jim.id })
    challengeUtils.solveIf(challenges.loginBenderChallenge, () => { return user.id === users.bender.id })
    challengeUtils.solveIf(challenges.ghostLoginChallenge, () => { return user.id === users.chris.id })
    if (challengeUtils.notSolved(challenges.ephemeralAccountantChallenge) && user.email === 'acc0unt4nt@' + config.get<string>('application.domain') && user.role === 'accounting') {
      UserModel.count({ where: { email: 'acc0unt4nt@' + config.get<string>('application.domain') } }).then((count: number) => {
        if (count === 0) {
          challengeUtils.solve(challenges.ephemeralAccountantChallenge)
        }
      }).catch(() => {
        throw new Error('Unable to verify challenges! Try again')
      })
    }
  }
}
